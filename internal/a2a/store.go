package a2a

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/LeaflowNET/run-agent/internal/config"
)

const (
	maxPersistedTasks     = 500
	maxPersistedContexts  = 500
	maxPushConfigsPerTask = 8
	maxInboundFileBytes   = 10 << 20 // 10 MiB per inbound A2A file part
)

// ContextBinding maps an A2A contextId to its durable runtime sessionID and isolated workspace directory.
type ContextBinding struct {
	ContextID string    `json:"context_id"`
	SessionID string    `json:"session_id"`
	Directory string    `json:"directory"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type persistedState struct {
	Contexts    map[string]*ContextBinding                       `json:"contexts"`
	Tasks       map[string]*Task                                 `json:"tasks"`
	TaskOwners  map[string]string                                `json:"task_owners,omitempty"`
	PushConfigs map[string]map[string]*TaskPushNotificationConfig `json:"push_configs,omitempty"`
}

// StateStore durably persists A2A contextId -> sessionID mappings, recent A2A tasks,
// task ownership, and redacted push notification metadata under /data/.leaflow/a2a_state.json.
// Webhook secrets (Token / Authentication.Credentials) are held strictly in memory and never written to disk.
type StateStore struct {
	path        string
	mu          sync.RWMutex
	contexts    map[string]*ContextBinding
	tasks       map[string]*Task
	taskOwners  map[string]string
	pushConfigs map[string]map[string]*TaskPushNotificationConfig
}

func NewStateStore(statePath string) *StateStore {
	s := &StateStore{
		path:        statePath,
		contexts:    make(map[string]*ContextBinding),
		tasks:       make(map[string]*Task),
		taskOwners:  make(map[string]string),
		pushConfigs: make(map[string]map[string]*TaskPushNotificationConfig),
	}
	s.load()
	return s
}

func (s *StateStore) load() {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		_ = os.Rename(s.path, fmt.Sprintf("%s.corrupt.%d", s.path, time.Now().UTC().Unix()))
		return
	}
	if st.Contexts != nil {
		s.contexts = st.Contexts
	}
	if st.TaskOwners != nil {
		s.taskOwners = st.TaskOwners
	}
	if st.PushConfigs != nil {
		s.pushConfigs = st.PushConfigs
	}
	if st.Tasks != nil {
		nowTS := formatTimestamp(time.Now())
		reconciled := false
		for _, t := range st.Tasks {
			if t == nil {
				continue
			}
			// Any task persisted in a non-terminal state has no live runner after a container restart;
			// reconcile it to TASK_STATE_FAILED so callers never observe permanently orphaned running tasks.
			if !isTerminalTaskState(t.Status.State) {
				t.Status = TaskStatus{
					State:     StateFailed,
					Timestamp: nowTS,
					Message: &Message{
						MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
						Role:      RoleAgent,
						ContextID: t.ContextID,
						TaskID:    t.ID,
						Parts:     []Part{NewTextPart("Agent container restarted while task was in progress")},
					},
				}
				if t.Metadata != nil {
					delete(t.Metadata, "pending_permission_id")
					delete(t.Metadata, "pending_permission_action")
					delete(t.Metadata, "pending_permission_count")
				}
				reconciled = true
			}
		}
		s.tasks = st.Tasks
		if reconciled {
			s.persistLocked()
		}
	}
}

func (s *StateStore) persistLocked() {
	if s.path == "" {
		return
	}
	if len(s.contexts) > maxPersistedContexts {
		type entry struct {
			id string
			ts time.Time
		}
		list := make([]entry, 0, len(s.contexts))
		for id, c := range s.contexts {
			list = append(list, entry{id: id, ts: c.UpdatedAt})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].ts.Before(list[j].ts) })
		for i := 0; i < len(list)-maxPersistedContexts; i++ {
			delete(s.contexts, list[i].id)
		}
	}
	if len(s.tasks) > maxPersistedTasks {
		type entry struct {
			id       string
			ts       string
			terminal bool
		}
		list := make([]entry, 0, len(s.tasks))
		for id, t := range s.tasks {
			list = append(list, entry{id: id, ts: t.Status.Timestamp, terminal: isTerminalTaskState(t.Status.State)})
		}
		// Always evict oldest terminal tasks before ever touching active WORKING/INPUT_REQUIRED tasks.
		sort.Slice(list, func(i, j int) bool {
			if list[i].terminal != list[j].terminal {
				return list[i].terminal
			}
			return list[i].ts < list[j].ts
		})
		for i := 0; i < len(list)-maxPersistedTasks; i++ {
			delete(s.tasks, list[i].id)
			delete(s.taskOwners, list[i].id)
			delete(s.pushConfigs, list[i].id)
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return
	}
	// Strip write-only webhook secrets before persisting to disk so a2a_state.json never holds raw credentials.
	redactedPush := make(map[string]map[string]*TaskPushNotificationConfig, len(s.pushConfigs))
	for taskID, byID := range s.pushConfigs {
		if len(byID) == 0 {
			continue
		}
		inner := make(map[string]*TaskPushNotificationConfig, len(byID))
		for cfgID, cfg := range byID {
			inner[cfgID] = redactPushConfig(cfg)
		}
		redactedPush[taskID] = inner
	}
	raw, err := json.Marshal(persistedState{
		Contexts:    s.contexts,
		Tasks:       s.tasks,
		TaskOwners:  s.taskOwners,
		PushConfigs: redactedPush,
	})
	if err != nil {
		return
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, s.path)
}

func (s *StateStore) GetContext(contextID string) (*ContextBinding, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.contexts[contextID]
	if !ok {
		return nil, false
	}
	cp := *b
	return &cp, true
}

func (s *StateStore) PutContext(b ContextBinding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if b.CreatedAt.IsZero() {
		b.CreatedAt = now
	}
	b.UpdatedAt = now
	cp := b
	s.contexts[b.ContextID] = &cp
	s.persistLocked()
}

func (s *StateStore) GetTask(taskID string) (*Task, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[taskID]
	if !ok {
		return nil, false
	}
	return cloneTask(t), true
}

func (s *StateStore) PutTask(t *Task) {
	if t == nil || t.ID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tasks[t.ID] = cloneTask(t)
	s.persistLocked()
}

func (s *StateStore) GetTaskOwner(taskID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.taskOwners[taskID]
}

// CreateTaskIfAbsent atomically registers a new task and its owner if its ID does not already exist.
func (s *StateStore) CreateTaskIfAbsent(t *Task, ownerID string) (*Task, bool) {
	if t == nil || t.ID == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.tasks[t.ID]; ok {
		return cloneTask(existing), false
	}
	s.tasks[t.ID] = cloneTask(t)
	if ownerID != "" {
		s.taskOwners[t.ID] = ownerID
	}
	s.persistLocked()
	return nil, true
}

// CancelTask atomically marks a non-terminal task as canceled, returning (snapshot, transitioned, exists).
func (s *StateStore) CancelTask(taskID, nowTS string) (*Task, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[taskID]
	if !ok {
		return nil, false, false
	}
	if isTerminalTaskState(t.Status.State) {
		return cloneTask(t), false, true
	}
	t.Status = TaskStatus{
		State:     StateCanceled,
		Timestamp: nowTS,
	}
	s.persistLocked()
	return cloneTask(t), true, true
}

// ListTasksFilter specifies optional filters and pagination for ListTasks.
type ListTasksFilter struct {
	OwnerID              string
	ContextID            string
	Status               string
	PageSize             int
	Offset               int
	HistoryLength        *int
	StatusTimestampAfter *time.Time
	IncludeArtifacts     bool
}

// ListTasks returns tasks matching filter sorted newest-first along with total matching count.
func (s *StateStore) ListTasks(filter ListTasksFilter) ([]*Task, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	wantStatus := ""
	if strings.TrimSpace(filter.Status) != "" {
		wantStatus = normalizeV1TaskState(filter.Status)
	}

	matched := make([]*Task, 0, len(s.tasks))
	for _, t := range s.tasks {
		if filter.OwnerID != "" {
			if owner := s.taskOwners[t.ID]; owner != "" && owner != filter.OwnerID {
				continue
			}
		}
		if filter.ContextID != "" && t.ContextID != filter.ContextID {
			continue
		}
		if wantStatus != "" && normalizeV1TaskState(t.Status.State) != wantStatus {
			continue
		}
		if filter.StatusTimestampAfter != nil {
			ts, err := time.Parse(time.RFC3339Nano, t.Status.Timestamp)
			if err != nil || !ts.After(*filter.StatusTimestampAfter) {
				continue
			}
		}
		matched = append(matched, cloneTask(t))
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Status.Timestamp != matched[j].Status.Timestamp {
			return matched[i].Status.Timestamp > matched[j].Status.Timestamp
		}
		return matched[i].ID > matched[j].ID
	})

	total := len(matched)
	pageSize := filter.PageSize
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 100 {
		pageSize = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return []*Task{}, total
	}
	end := offset + pageSize
	if end > total {
		end = total
	}
	page := matched[offset:end]
	for _, t := range page {
		normalizeTaskV1InPlace(t)
		applyHistoryLength(t, filter.HistoryLength)
		if !filter.IncludeArtifacts {
			t.Artifacts = nil
		}
	}
	return page, total
}

// PutPushConfig registers or updates a push notification config for an existing task and returns a redacted copy.
func (s *StateStore) PutPushConfig(cfg *TaskPushNotificationConfig) (*TaskPushNotificationConfig, error) {
	if cfg == nil || strings.TrimSpace(cfg.TaskID) == "" {
		return nil, fmt.Errorf("taskId is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tasks[cfg.TaskID]; !exists {
		return nil, errTaskNotFound
	}
	byID := s.pushConfigs[cfg.TaskID]
	if byID == nil {
		byID = make(map[string]*TaskPushNotificationConfig)
		s.pushConfigs[cfg.TaskID] = byID
	}
	cp := clonePushConfig(cfg)
	cp.ID = strings.TrimSpace(cp.ID)
	if cp.ID == "" {
		cp.ID = "push_" + uuid.Must(uuid.NewV7()).String()
	}
	cp.URL = strings.TrimSpace(cp.URL)
	cp.Token = strings.TrimSpace(cp.Token)
	cp.Authentication = normalizePushAuth(cp.Authentication)

	if _, updating := byID[cp.ID]; !updating && len(byID) >= maxPushConfigsPerTask {
		return nil, fmt.Errorf("task %q already has the maximum of %d push notification configs", cp.TaskID, maxPushConfigsPerTask)
	}
	byID[cp.ID] = cp
	s.persistLocked()
	return redactPushConfig(cp), nil
}

// GetPushConfig retrieves one redacted push notification config for taskID.
func (s *StateStore) GetPushConfig(taskID, configID string) (*TaskPushNotificationConfig, bool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, exists := s.tasks[taskID]; !exists {
		return nil, false, false
	}
	cfg, ok := s.pushConfigs[taskID][configID]
	if !ok {
		return nil, true, false
	}
	return redactPushConfig(cfg), true, true
}

// ListPushConfigs returns a paginated, ID-sorted slice of redacted push configs for taskID.
func (s *StateStore) ListPushConfigs(taskID string, pageSize, offset int) (configs []*TaskPushNotificationConfig, total int, taskExists bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, exists := s.tasks[taskID]; !exists {
		return nil, 0, false
	}
	byID := s.pushConfigs[taskID]
	all := make([]*TaskPushNotificationConfig, 0, len(byID))
	for _, cfg := range byID {
		all = append(all, redactPushConfig(cfg))
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	total = len(all)
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 100 {
		pageSize = 100
	}
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return []*TaskPushNotificationConfig{}, total, true
	}
	end := offset + pageSize
	if end > total {
		end = total
	}
	return all[offset:end], total, true
}

// DeletePushConfig deletes a push notification config for taskID.
func (s *StateStore) DeletePushConfig(taskID, configID string) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tasks[taskID]; !exists {
		return false, false
	}
	byID := s.pushConfigs[taskID]
	if _, ok := byID[configID]; !ok {
		return true, false
	}
	delete(byID, configID)
	if len(byID) == 0 {
		delete(s.pushConfigs, taskID)
	}
	s.persistLocked()
	return true, true
}

// SnapshotPushConfigs returns full in-memory copies (including delivery secrets) for outbound webhook delivery.
func (s *StateStore) SnapshotPushConfigs(taskID string) []*TaskPushNotificationConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byID := s.pushConfigs[taskID]
	if len(byID) == 0 {
		return nil
	}
	out := make([]*TaskPushNotificationConfig, 0, len(byID))
	for _, cfg := range byID {
		out = append(out, clonePushConfig(cfg))
	}
	return out
}

// resolveWorkspaceDir computes and creates the jailed workspace directory for an A2A contextId.
func resolveWorkspaceDir(cfg config.ShimConfig, contextID string) (string, error) {
	mode := config.EffectiveA2AWorkspaceMode(cfg)
	var target string
	if mode == "shared" {
		target = cfg.DefaultWorkspaceDir
	} else {
		safe := config.SanitizePathSegment(contextID, "ctx")
		sum := sha256.Sum256([]byte(contextID))
		dirName := fmt.Sprintf("%s-%s", safe, hex.EncodeToString(sum[:4]))
		target = filepath.Join(cfg.SessionsRootDir, dirName)
	}
	if !config.IsPathWithinRoot(target, cfg.DataRootDir) {
		return "", fmt.Errorf("resolved workspace %q escapes data root %q", target, cfg.DataRootDir)
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return "", fmt.Errorf("create workspace dir %s: %w", target, err)
	}
	if !config.IsPathWithinRoot(target, cfg.DataRootDir) {
		return "", fmt.Errorf("resolved workspace %q escapes data root %q via symlink", target, cfg.DataRootDir)
	}
	return target, nil
}

// saveInboundA2AFile persists an inbound A2A FilePart safely under <sessionDir>/.a2a_inputs/.
func saveInboundA2AFile(sessionDir, dataRoot, filename string, data []byte) (string, error) {
	if len(data) > maxInboundFileBytes {
		return "", fmt.Errorf("file attachment exceeds %d byte limit", maxInboundFileBytes)
	}
	inputsDir := filepath.Join(sessionDir, ".a2a_inputs")
	if !config.IsPathWithinRoot(inputsDir, dataRoot) {
		return "", fmt.Errorf("invalid inputs directory")
	}
	if err := os.MkdirAll(inputsDir, 0o755); err != nil {
		return "", err
	}
	safeName := config.SanitizePathSegment(filepath.Base(filename), "attachment.bin")
	uniqueName := uuid.Must(uuid.NewV7()).String()[:8] + "-" + safeName
	target := filepath.Join(inputsDir, uniqueName)
	if !config.IsPathWithinRoot(target, inputsDir) {
		return "", fmt.Errorf("invalid attachment filename")
	}
	if err := os.WriteFile(target, data, 0o600); err != nil {
		return "", err
	}
	return "file://" + target, nil
}
