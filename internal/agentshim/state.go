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
	maxPersistedTasks    = 500
	maxPersistedContexts = 500
	maxInboundFileBytes  = 10 << 20 // 10 MiB per inbound A2A file part
)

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
	Contexts map[string]*ContextBinding `json:"contexts"`
	Tasks    map[string]*A2ATask        `json:"tasks"`
}

// A2AStateStore durably persists A2A contextId -> sessionID mappings and recent A2A tasks
// under /data/.leaflow/a2a_state.json so context continuity survives container restarts.
type A2AStateStore struct {
	path     string
	mu       sync.RWMutex
	contexts map[string]*ContextBinding
	tasks    map[string]*A2ATask
}

func NewA2AStateStore(statePath string) *A2AStateStore {
	s := &A2AStateStore{
		path:     statePath,
		contexts: make(map[string]*ContextBinding),
		tasks:    make(map[string]*A2ATask),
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
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return
	}
	raw, err := json.MarshalIndent(a2aPersistedState{
		Contexts: s.contexts,
		Tasks:    s.tasks,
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

func cloneA2ATask(t *A2ATask) *A2ATask {
	if t == nil {
		return nil
	}
	raw, err := json.Marshal(t)
	if err != nil {
		cp := *t
		return &cp
	}
	var out A2ATask
	if err := json.Unmarshal(raw, &out); err != nil {
		cp := *t
		return &cp
	}
	return &out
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
