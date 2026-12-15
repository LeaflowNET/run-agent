package agentshim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/LeaflowNET/run-agent/internal/agentspec"
)

const (
	maxPersistedTasks     = 500
	maxPersistedContexts  = 500
	maxPushConfigsPerTask = 8
	maxInboundFileBytes   = 10 << 20 // 10 MiB per inbound A2A file part
)

// A2APushAuthInfo describes optional outbound authentication for A2A webhook push notifications.
// A2A v1.0 uses singular `scheme`; legacy v0.3 `schemes` is accepted on input and normalized to `scheme`.
type A2APushAuthInfo struct {
	Scheme      string   `json:"scheme,omitempty"`
	Schemes     []string `json:"schemes,omitempty"`
	Credentials string   `json:"credentials,omitempty"`
}

// TaskPushNotificationConfig configures one webhook push endpoint bound to an A2A task.
type TaskPushNotificationConfig struct {
	ID             string           `json:"id"`
	TaskID         string           `json:"taskId"`
	URL            string           `json:"url"`
	Token          string           `json:"token,omitempty"`
	Authentication *A2APushAuthInfo `json:"authentication,omitempty"`
}

func normalizePushAuth(auth *A2APushAuthInfo) *A2APushAuthInfo {
	if auth == nil {
		return nil
	}
	scheme := strings.TrimSpace(auth.Scheme)
	if scheme == "" {
		for _, s := range auth.Schemes {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				scheme = trimmed
				break
			}
		}
	}
	creds := strings.TrimSpace(auth.Credentials)
	if scheme == "" && creds == "" {
		return nil
	}
	return &A2APushAuthInfo{
		Scheme:      scheme,
		Credentials: creds,
	}
}

func clonePushConfig(cfg *TaskPushNotificationConfig) *TaskPushNotificationConfig {
	if cfg == nil {
		return nil
	}
	cp := *cfg
	if cfg.Authentication != nil {
		authCopy := *cfg.Authentication
		if len(cfg.Authentication.Schemes) > 0 {
			authCopy.Schemes = append([]string(nil), cfg.Authentication.Schemes...)
		}
		cp.Authentication = &authCopy
	}
	return &cp
}

var safeSegmentRE = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// ContextBinding maps an A2A contextId to its durable runtime sessionID and isolated workspace directory.
type ContextBinding struct {
	ContextID string    `json:"context_id"`
	SessionID string    `json:"session_id"`
	Directory string    `json:"directory"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type a2aPersistedState struct {
	Contexts    map[string]*ContextBinding                       `json:"contexts"`
	Tasks       map[string]*A2ATask                              `json:"tasks"`
	PushConfigs map[string]map[string]*TaskPushNotificationConfig `json:"push_configs,omitempty"`
}

// A2AStateStore durably persists A2A contextId -> sessionID mappings, recent A2A tasks,
// and per-task push notification configs under /data/.leaflow/a2a_state.json so state survives restarts.
type A2AStateStore struct {
	path        string
	mu          sync.RWMutex
	contexts    map[string]*ContextBinding
	tasks       map[string]*A2ATask
	pushConfigs map[string]map[string]*TaskPushNotificationConfig
}

func NewA2AStateStore(statePath string) *A2AStateStore {
	s := &A2AStateStore{
		path:        statePath,
		contexts:    make(map[string]*ContextBinding),
		tasks:       make(map[string]*A2ATask),
		pushConfigs: make(map[string]map[string]*TaskPushNotificationConfig),
	}
	s.load()
	return s
}

func (s *A2AStateStore) load() {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var st a2aPersistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		// Preserve corrupt file for forensic inspection instead of silently wiping it on next write.
		_ = os.Rename(s.path, fmt.Sprintf("%s.corrupt.%d", s.path, time.Now().UTC().Unix()))
		return
	}
	if st.Contexts != nil {
		s.contexts = st.Contexts
	}
	if st.Tasks != nil {
		s.tasks = st.Tasks
	}
	if st.PushConfigs != nil {
		s.pushConfigs = st.PushConfigs
	}
}

func (s *A2AStateStore) persistLocked() {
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
			id string
			ts string
		}
		list := make([]entry, 0, len(s.tasks))
		for id, t := range s.tasks {
			list = append(list, entry{id: id, ts: t.Status.Timestamp})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].ts < list[j].ts })
		for i := 0; i < len(list)-maxPersistedTasks; i++ {
			delete(s.tasks, list[i].id)
			delete(s.pushConfigs, list[i].id)
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return
	}
	raw, err := json.MarshalIndent(a2aPersistedState{
		Contexts:    s.contexts,
		Tasks:       s.tasks,
		PushConfigs: s.pushConfigs,
	}, "", "  ")
	if err != nil {
		return
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, s.path)
}

func (s *A2AStateStore) GetContext(contextID string) (*ContextBinding, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.contexts[contextID]
	if !ok {
		return nil, false
	}
	cp := *b
	return &cp, true
}

func (s *A2AStateStore) PutContext(b ContextBinding) {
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

func (s *A2AStateStore) GetTask(taskID string) (*A2ATask, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[taskID]
	if !ok {
		return nil, false
	}
	return cloneA2ATask(t), true
}

func (s *A2AStateStore) PutTask(t *A2ATask) {
	if t == nil || t.ID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tasks[t.ID] = cloneA2ATask(t)
	s.persistLocked()
}

// CreateTaskIfAbsent atomically registers a new task if its ID does not already exist.
// Returns (existing, false) on duplicate ID or (nil, true) when newly inserted.
func (s *A2AStateStore) CreateTaskIfAbsent(t *A2ATask) (*A2ATask, bool) {
	if t == nil || t.ID == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.tasks[t.ID]; ok {
		return cloneA2ATask(existing), false
	}
	s.tasks[t.ID] = cloneA2ATask(t)
	s.persistLocked()
	return nil, true
}

func isTerminalTaskState(state string) bool {
	switch normalizeV1TaskState(state) {
	case A2AStateCompleted, A2AStateFailed, A2AStateCanceled, A2AStateRejected:
		return true
	default:
		return false
	}
}

// CancelTask atomically marks a non-terminal task as canceled, returning the updated snapshot
// and whether the task transitioned (false if already terminal).
func (s *A2AStateStore) CancelTask(taskID, nowTS string) (*A2ATask, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[taskID]
	if !ok {
		return nil, false, false
	}
	if isTerminalTaskState(t.Status.State) {
		return cloneA2ATask(t), false, true
	}
	t.Status = A2ATaskStatus{
		State:     A2AStateCanceled,
		Timestamp: nowTS,
	}
	s.persistLocked()
	return cloneA2ATask(t), true, true
}

// A2AListTasksFilter specifies optional filters and pagination for ListTasks.
type A2AListTasksFilter struct {
	ContextID            string
	Status               string
	PageSize             int
	Offset               int
	HistoryLength        *int
	StatusTimestampAfter *time.Time
	IncludeArtifacts     bool
}

// ListTasks returns tasks matching filter sorted newest-first along with total matching count.
func (s *A2AStateStore) ListTasks(filter A2AListTasksFilter) ([]*A2ATask, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	wantStatus := ""
	if strings.TrimSpace(filter.Status) != "" {
		wantStatus = normalizeV1TaskState(filter.Status)
	}

	matched := make([]*A2ATask, 0, len(s.tasks))
	for _, t := range s.tasks {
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
		matched = append(matched, cloneA2ATask(t))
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
		return []*A2ATask{}, total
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

// PutPushConfig registers or updates a push notification config for an existing task.
// Returns errTaskNotFound if the task does not exist, or an error if the per-task config cap is exceeded.
func (s *A2AStateStore) PutPushConfig(cfg *TaskPushNotificationConfig) (*TaskPushNotificationConfig, error) {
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
	return clonePushConfig(cp), nil
}

// GetPushConfig retrieves one push notification config for taskID.
// Returns (cfg, taskExists, configExists).
func (s *A2AStateStore) GetPushConfig(taskID, configID string) (*TaskPushNotificationConfig, bool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, exists := s.tasks[taskID]; !exists {
		return nil, false, false
	}
	cfg, ok := s.pushConfigs[taskID][configID]
	if !ok {
		return nil, true, false
	}
	return clonePushConfig(cfg), true, true
}

// ListPushConfigs returns a paginated, ID-sorted slice of push configs for taskID.
func (s *A2AStateStore) ListPushConfigs(taskID string, pageSize, offset int) (configs []*TaskPushNotificationConfig, total int, taskExists bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, exists := s.tasks[taskID]; !exists {
		return nil, 0, false
	}
	byID := s.pushConfigs[taskID]
	all := make([]*TaskPushNotificationConfig, 0, len(byID))
	for _, cfg := range byID {
		all = append(all, clonePushConfig(cfg))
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
// Returns (taskExists, deleted).
func (s *A2AStateStore) DeletePushConfig(taskID, configID string) (bool, bool) {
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

// SnapshotPushConfigs returns a fast shallow-safe copy of all push configs attached to taskID.
func (s *A2AStateStore) SnapshotPushConfigs(taskID string) []*TaskPushNotificationConfig {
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

func cloneA2ATask(t *A2ATask) *A2ATask {
	if t == nil {
		return nil
	}
	cp := &A2ATask{
		ID:        t.ID,
		ContextID: t.ContextID,
		Status:    cloneA2ATaskStatus(t.Status),
		Metadata:  cloneAnyMap(t.Metadata),
	}
	if len(t.Artifacts) > 0 {
		cp.Artifacts = make([]A2AArtifact, len(t.Artifacts))
		for i := range t.Artifacts {
			cp.Artifacts[i] = cloneA2AArtifact(t.Artifacts[i])
		}
	}
	if len(t.History) > 0 {
		cp.History = make([]A2AMessage, len(t.History))
		for i := range t.History {
			cp.History[i] = *cloneA2AMessage(&t.History[i])
		}
	}
	return cp
}

func cloneA2ATaskStatus(st A2ATaskStatus) A2ATaskStatus {
	return A2ATaskStatus{
		State:     st.State,
		Message:   cloneA2AMessage(st.Message),
		Timestamp: st.Timestamp,
	}
}

func cloneA2AMessage(m *A2AMessage) *A2AMessage {
	if m == nil {
		return nil
	}
	cp := &A2AMessage{
		MessageID: m.MessageID,
		Role:      m.Role,
		ContextID: m.ContextID,
		TaskID:    m.TaskID,
		Metadata:  cloneAnyMap(m.Metadata),
	}
	if len(m.Parts) > 0 {
		cp.Parts = make([]A2APart, len(m.Parts))
		for i := range m.Parts {
			cp.Parts[i] = cloneA2APart(m.Parts[i])
		}
	}
	return cp
}

func cloneA2APart(p A2APart) A2APart {
	cp := A2APart{
		Raw:       p.Raw,
		URL:       p.URL,
		MediaType: p.MediaType,
		Filename:  p.Filename,
		Data:      cloneAnyValue(p.Data),
		Metadata:  cloneAnyMap(p.Metadata),
		Type:      p.Type,
	}
	if p.Text != nil {
		txt := *p.Text
		cp.Text = &txt
	}
	if p.File != nil {
		fc := *p.File
		cp.File = &fc
	}
	return cp
}

func cloneA2AArtifact(a A2AArtifact) A2AArtifact {
	cp := A2AArtifact{
		ArtifactID:  a.ArtifactID,
		Name:        a.Name,
		Description: a.Description,
		Metadata:    cloneAnyMap(a.Metadata),
	}
	if len(a.Parts) > 0 {
		cp.Parts = make([]A2APart, len(a.Parts))
		for i := range a.Parts {
			cp.Parts[i] = cloneA2APart(a.Parts[i])
		}
	}
	return cp
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	cp := make(map[string]any, len(m))
	for k, v := range m {
		cp[k] = cloneAnyValue(v)
	}
	return cp
}

func cloneAnyValue(v any) any {
	switch tv := v.(type) {
	case nil, string, bool, int, int64, float64, float32:
		return tv
	case map[string]any:
		return cloneAnyMap(tv)
	case []any:
		out := make([]any, len(tv))
		for i := range tv {
			out[i] = cloneAnyValue(tv[i])
		}
		return out
	case []string:
		return append([]string(nil), tv...)
	case map[string]string:
		out := make(map[string]string, len(tv))
		for k, val := range tv {
			out[k] = val
		}
		return out
	default:
		// Rare custom nested type fallback: roundtrip only for unrecognized composite types.
		raw, err := json.Marshal(tv)
		if err != nil {
			return tv
		}
		var cloned any
		if err := json.Unmarshal(raw, &cloned); err != nil {
			return tv
		}
		return cloned
	}
}

// resolveWorkspaceDir computes and creates the jailed workspace directory for an A2A contextId.
// Appends a short SHA-256 hash of raw contextID so distinct IDs (e.g. "team/a" vs "team_a")
// never alias to the same directory.
func resolveWorkspaceDir(cfg agentspec.ShimConfig, contextID string) (string, error) {
	mode := effectiveA2AWorkspaceMode(cfg)
	var target string
	if mode == "shared" {
		target = cfg.DefaultWorkspaceDir
	} else {
		safe := sanitizePathSegment(contextID, "ctx")
		sum := sha256.Sum256([]byte(contextID))
		dirName := fmt.Sprintf("%s-%s", safe, hex.EncodeToString(sum[:4]))
		target = filepath.Join(cfg.SessionsRootDir, dirName)
	}
	if !isPathWithinRoot(target, cfg.DataRootDir) {
		return "", fmt.Errorf("resolved workspace %q escapes data root %q", target, cfg.DataRootDir)
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return "", fmt.Errorf("create workspace dir %s: %w", target, err)
	}
	if !isPathWithinRoot(target, cfg.DataRootDir) {
		return "", fmt.Errorf("resolved workspace %q escapes data root %q via symlink", target, cfg.DataRootDir)
	}
	return target, nil
}

// saveInboundA2AFile persists an inbound A2A FilePart safely under <sessionDir>/.a2a_inputs/
// with a unique prefix so concurrent or repeated attachments with the same filename never clobber.
func saveInboundA2AFile(sessionDir, dataRoot, filename string, data []byte) (string, error) {
	if len(data) > maxInboundFileBytes {
		return "", fmt.Errorf("file attachment exceeds %d byte limit", maxInboundFileBytes)
	}
	inputsDir := filepath.Join(sessionDir, ".a2a_inputs")
	if !isPathWithinRoot(inputsDir, dataRoot) {
		return "", fmt.Errorf("invalid inputs directory")
	}
	if err := os.MkdirAll(inputsDir, 0o755); err != nil {
		return "", err
	}
	safeName := sanitizePathSegment(filepath.Base(filename), "attachment.bin")
	uniqueName := uuid.Must(uuid.NewV7()).String()[:8] + "-" + safeName
	target := filepath.Join(inputsDir, uniqueName)
	if !isPathWithinRoot(target, inputsDir) {
		return "", fmt.Errorf("invalid attachment filename")
	}
	if err := os.WriteFile(target, data, 0o600); err != nil {
		return "", err
	}
	return "file://" + target, nil
}

func sanitizePathSegment(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	s = safeSegmentRE.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._-")
	if s == "" || s == "." || s == ".." {
		return fallback
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

const maxSymlinkHops = 40

// resolveCanonicalPath walks upward to the deepest existing ancestor, runs filepath.EvalSymlinks
// on that ancestor, explicitly resolves dangling symlinks via os.Lstat/os.Readlink, and rejoins
// any non-existent trailing segments so symlink escapes (including dangling symlinks) cannot bypass jail.
func resolveCanonicalPath(p string) (string, error) {
	return resolveCanonicalPathHops(p, 0)
}

func resolveCanonicalPathHops(p string, hops int) (string, error) {
	if hops > maxSymlinkHops {
		return "", fmt.Errorf("too many symlink hops")
	}
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("path must be absolute")
	}
	var tail []string
	cur := cleaned
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		// Detect dangling symlinks: EvalSymlinks returns ENOENT when the symlink itself exists
		// but its target does not yet exist. Follow the link explicitly so writes through
		// a dangling symlink pointing outside /data are caught by the jail.
		if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			linkTarget, rerr := os.Readlink(cur)
			if rerr != nil {
				return "", rerr
			}
			if !filepath.IsAbs(linkTarget) {
				linkTarget = filepath.Join(filepath.Dir(cur), linkTarget)
			}
			for i := len(tail) - 1; i >= 0; i-- {
				linkTarget = filepath.Join(linkTarget, tail[i])
			}
			return resolveCanonicalPathHops(linkTarget, hops+1)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// isPathWithinRoot validates that candidate (including any symlink targets) is strictly equal to or inside root.
func isPathWithinRoot(candidate, root string) bool {
	if strings.ContainsRune(candidate, 0) || strings.ContainsRune(root, 0) {
		return false
	}
	cand, err := resolveCanonicalPath(candidate)
	if err != nil {
		return false
	}
	base, err := resolveCanonicalPath(root)
	if err != nil {
		return false
	}
	if cand == base {
		return true
	}
	if !strings.HasSuffix(base, string(filepath.Separator)) {
		base += string(filepath.Separator)
	}
	return strings.HasPrefix(cand, base)
}
