// Package a2a implements the Agent-to-Agent (A2A) v1.0 protocol (with v0.3 legacy
// JSON-RPC compatibility), including AgentCard discovery, JSON-RPC 2.0 & HTTP+JSON
// REST bindings, SSE streaming, webhook push notifications, and INPUT_REQUIRED
// permission escalation/resume.
package a2a

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	errTaskNotFound      = errors.New("task not found")
	errTaskNotCancelable = errors.New("task is already in a terminal state and cannot be canceled")
)

const (
	timestampLayout = "2006-01-02T15:04:05.000Z"

	StateSubmitted     = "TASK_STATE_SUBMITTED"
	StateWorking       = "TASK_STATE_WORKING"
	StateCompleted     = "TASK_STATE_COMPLETED"
	StateFailed        = "TASK_STATE_FAILED"
	StateCanceled      = "TASK_STATE_CANCELED"
	StateInputRequired = "TASK_STATE_INPUT_REQUIRED"
	StateRejected      = "TASK_STATE_REJECTED"
	StateAuthRequired  = "TASK_STATE_AUTH_REQUIRED"

	RoleUser  = "ROLE_USER"
	RoleAgent = "ROLE_AGENT"
)

type Part struct {
	Text      *string        `json:"text,omitempty"`
	Raw       string         `json:"raw,omitempty"`
	URL       string         `json:"url,omitempty"`
	MediaType string         `json:"mediaType,omitempty"`
	Filename  string         `json:"filename,omitempty"`
	Data      any            `json:"data,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`

	// Legacy v0.3 inbound compatibility fields (never populated in v1.0 responses).
	Type string      `json:"type,omitempty"`
	File *LegacyFile `json:"file,omitempty"`
}

func NewTextPart(text string) Part {
	return Part{Text: &text}
}

func (p Part) TextValue() string {
	if p.Text == nil {
		return ""
	}
	return *p.Text
}

type LegacyFile struct {
	Name     string `json:"name,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Bytes    string `json:"bytes,omitempty"`
	URI      string `json:"uri,omitempty"`
}

type Message struct {
	MessageID string         `json:"messageId"`
	Role      string         `json:"role"`
	Parts     []Part         `json:"parts"`
	ContextID string         `json:"contextId,omitempty"`
	TaskID    string         `json:"taskId,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type TaskStatus struct {
	State     string   `json:"state"`
	Message   *Message `json:"message,omitempty"`
	Timestamp string   `json:"timestamp"`
}

type Artifact struct {
	ArtifactID  string         `json:"artifactId"`
	Name        string         `json:"name,omitempty"`
	Description string         `json:"description,omitempty"`
	Parts       []Part         `json:"parts"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

type Task struct {
	ID        string         `json:"id"`
	ContextID string         `json:"contextId"`
	Status    TaskStatus     `json:"status"`
	Artifacts []Artifact     `json:"artifacts,omitempty"`
	History   []Message      `json:"history,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type StatusUpdateEvent struct {
	TaskID    string     `json:"taskId"`
	ContextID string     `json:"contextId"`
	Status    TaskStatus `json:"status"`
	Final     *bool      `json:"final,omitempty"` // Only populated for legacy v0.3 streams
}

type ArtifactUpdateEvent struct {
	TaskID    string   `json:"taskId"`
	ContextID string   `json:"contextId"`
	Artifact  Artifact `json:"artifact"`
	Append    bool     `json:"append,omitempty"`
	LastChunk bool     `json:"lastChunk,omitempty"`
}

type StreamEvent struct {
	StatusUpdate   *StatusUpdateEvent   `json:"statusUpdate,omitempty"`
	ArtifactUpdate *ArtifactUpdateEvent `json:"artifactUpdate,omitempty"`
	Task           *Task                `json:"task,omitempty"`
	Message        *Message             `json:"message,omitempty"`
}

// PushAuthInfo describes optional outbound authentication for A2A webhook push notifications.
// A2A v1.0 uses singular `scheme`; legacy v0.3 `schemes` is accepted on input and normalized to `scheme`.
type PushAuthInfo struct {
	Scheme      string   `json:"scheme,omitempty"`
	Schemes     []string `json:"schemes,omitempty"`
	Credentials string   `json:"credentials,omitempty"`
}

// TaskPushNotificationConfig configures one webhook push endpoint bound to an A2A task.
type TaskPushNotificationConfig struct {
	ID             string        `json:"id"`
	TaskID         string        `json:"taskId"`
	URL            string        `json:"url"`
	Token          string        `json:"token,omitempty"`
	Authentication *PushAuthInfo `json:"authentication,omitempty"`
}

func formatTimestamp(t time.Time) string {
	return t.UTC().Format(timestampLayout)
}

func isTerminalTaskState(state string) bool {
	switch normalizeV1TaskState(state) {
	case StateCompleted, StateFailed, StateCanceled, StateRejected:
		return true
	default:
		return false
	}
}

func normalizeV1TaskState(state string) string {
	switch strings.TrimSpace(state) {
	case StateSubmitted, "submitted":
		return StateSubmitted
	case StateWorking, "working":
		return StateWorking
	case StateCompleted, "completed":
		return StateCompleted
	case StateFailed, "failed":
		return StateFailed
	case StateCanceled, "canceled":
		return StateCanceled
	case StateInputRequired, "input-required":
		return StateInputRequired
	case StateRejected, "rejected":
		return StateRejected
	case StateAuthRequired, "auth-required":
		return StateAuthRequired
	default:
		return strings.TrimSpace(state)
	}
}

func toLegacyTaskState(state string) string {
	switch normalizeV1TaskState(state) {
	case StateSubmitted:
		return "submitted"
	case StateWorking:
		return "working"
	case StateCompleted:
		return "completed"
	case StateFailed:
		return "failed"
	case StateCanceled:
		return "canceled"
	case StateInputRequired:
		return "input-required"
	case StateRejected:
		return "rejected"
	case StateAuthRequired:
		return "auth-required"
	default:
		return strings.TrimSpace(state)
	}
}

func normalizeV1Role(role string) string {
	switch strings.TrimSpace(role) {
	case RoleAgent, "agent":
		return RoleAgent
	case RoleUser, "user", "":
		return RoleUser
	default:
		return strings.TrimSpace(role)
	}
}

func toLegacyRole(role string) string {
	switch normalizeV1Role(role) {
	case RoleAgent:
		return "agent"
	default:
		return "user"
	}
}

func normalizeTaskV1InPlace(t *Task) {
	if t == nil {
		return
	}
	t.Status.State = normalizeV1TaskState(t.Status.State)
	if t.Status.Message != nil {
		t.Status.Message.Role = normalizeV1Role(t.Status.Message.Role)
	}
	for i := range t.History {
		t.History[i].Role = normalizeV1Role(t.History[i].Role)
	}
}

func toLegacyTask(t *Task) *Task {
	if t == nil {
		return nil
	}
	cp := cloneTask(t)
	cp.Status.State = toLegacyTaskState(cp.Status.State)
	if cp.Status.Message != nil {
		cp.Status.Message.Role = toLegacyRole(cp.Status.Message.Role)
	}
	for i := range cp.History {
		cp.History[i].Role = toLegacyRole(cp.History[i].Role)
	}
	return cp
}

func applyHistoryLength(t *Task, historyLength *int) {
	if t == nil || historyLength == nil {
		return
	}
	n := *historyLength
	if n <= 0 {
		t.History = nil
		return
	}
	if len(t.History) > n {
		t.History = t.History[len(t.History)-n:]
	}
}

func boolPtr(v bool) *bool { return &v }

func normalizePushAuth(auth *PushAuthInfo) *PushAuthInfo {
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
	return &PushAuthInfo{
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

// redactPushConfig removes write-only webhook secrets (Token and Authentication.Credentials)
// before returning push configs in API responses or persisting metadata to disk.
func redactPushConfig(cfg *TaskPushNotificationConfig) *TaskPushNotificationConfig {
	if cfg == nil {
		return nil
	}
	cp := clonePushConfig(cfg)
	cp.Token = ""
	if cp.Authentication != nil {
		cp.Authentication.Credentials = ""
		if cp.Authentication.Scheme == "" {
			cp.Authentication = nil
		}
	}
	return cp
}

func cloneTask(t *Task) *Task {
	if t == nil {
		return nil
	}
	cp := &Task{
		ID:        t.ID,
		ContextID: t.ContextID,
		Status:    cloneTaskStatus(t.Status),
		Metadata:  cloneAnyMap(t.Metadata),
	}
	if len(t.Artifacts) > 0 {
		cp.Artifacts = make([]Artifact, len(t.Artifacts))
		for i := range t.Artifacts {
			cp.Artifacts[i] = cloneArtifact(t.Artifacts[i])
		}
	}
	if len(t.History) > 0 {
		cp.History = make([]Message, len(t.History))
		for i := range t.History {
			cp.History[i] = *cloneMessage(&t.History[i])
		}
	}
	return cp
}

func cloneTaskStatus(st TaskStatus) TaskStatus {
	return TaskStatus{
		State:     st.State,
		Message:   cloneMessage(st.Message),
		Timestamp: st.Timestamp,
	}
}

func cloneMessage(m *Message) *Message {
	if m == nil {
		return nil
	}
	cp := &Message{
		MessageID: m.MessageID,
		Role:      m.Role,
		ContextID: m.ContextID,
		TaskID:    m.TaskID,
		Metadata:  cloneAnyMap(m.Metadata),
	}
	if len(m.Parts) > 0 {
		cp.Parts = make([]Part, len(m.Parts))
		for i := range m.Parts {
			cp.Parts[i] = clonePart(m.Parts[i])
		}
	}
	return cp
}

func clonePart(p Part) Part {
	cp := Part{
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

func cloneArtifact(a Artifact) Artifact {
	cp := Artifact{
		ArtifactID:  a.ArtifactID,
		Name:        a.Name,
		Description: a.Description,
		Metadata:    cloneAnyMap(a.Metadata),
	}
	if len(a.Parts) > 0 {
		cp.Parts = make([]Part, len(a.Parts))
		for i := range a.Parts {
			cp.Parts[i] = clonePart(a.Parts[i])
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
