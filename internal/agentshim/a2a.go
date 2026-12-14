package agentshim

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/LeaflowNET/run-agent/internal/agentspec"
	"github.com/LeaflowNET/run-agent/internal/agenttoken"
)

var (
	errTaskNotFound      = errors.New("task not found")
	errTaskNotCancelable = errors.New("task is already in a terminal state and cannot be canceled")
)

// ---------------------------------------------------------------------------
// A2A v1.0 Protocol Models (with v0.3 legacy JSON-RPC compatibility)
// ---------------------------------------------------------------------------

const (
	a2aTimestampLayout = "2006-01-02T15:04:05.000Z"

	A2AStateSubmitted     = "TASK_STATE_SUBMITTED"
	A2AStateWorking       = "TASK_STATE_WORKING"
	A2AStateCompleted     = "TASK_STATE_COMPLETED"
	A2AStateFailed        = "TASK_STATE_FAILED"
	A2AStateCanceled      = "TASK_STATE_CANCELED"
	A2AStateInputRequired = "TASK_STATE_INPUT_REQUIRED"
	A2AStateRejected      = "TASK_STATE_REJECTED"
	A2AStateAuthRequired  = "TASK_STATE_AUTH_REQUIRED"

	A2ARoleUser  = "ROLE_USER"
	A2ARoleAgent = "ROLE_AGENT"
)

type A2APart struct {
	Text      *string        `json:"text,omitempty"`
	Raw       string         `json:"raw,omitempty"`       // A2A v1.0 base64 bytes
	URL       string         `json:"url,omitempty"`       // A2A v1.0 remote URI
	MediaType string         `json:"mediaType,omitempty"` // A2A v1.0 mediaType
	Filename  string         `json:"filename,omitempty"`  // A2A v1.0 filename
	Data      any            `json:"data,omitempty"`      // A2A v1.0 structured JSON part
	Metadata  map[string]any `json:"metadata,omitempty"`

	// Legacy v0.3 inbound compatibility fields (never populated in v1.0 responses).
	Type string         `json:"type,omitempty"`
	File *A2ALegacyFile `json:"file,omitempty"`
}

func newTextPart(text string) A2APart {
	return A2APart{Text: &text}
}

func (p A2APart) TextValue() string {
	if p.Text == nil {
		return ""
	}
	return *p.Text
}

type A2ALegacyFile struct {
	Name     string `json:"name,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Bytes    string `json:"bytes,omitempty"`
	URI      string `json:"uri,omitempty"`
}

type A2AMessage struct {
	MessageID string         `json:"messageId"`
	Role      string         `json:"role"` // "ROLE_USER" | "ROLE_AGENT" (v1.0) or "user" | "agent" (v0.3)
	Parts     []A2APart      `json:"parts"`
	ContextID string         `json:"contextId,omitempty"`
	TaskID    string         `json:"taskId,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type A2ATaskStatus struct {
	State     string      `json:"state"`
	Message   *A2AMessage `json:"message,omitempty"`
	Timestamp string      `json:"timestamp"`
}

type A2AArtifact struct {
	ArtifactID  string         `json:"artifactId"`
	Name        string         `json:"name,omitempty"`
	Description string         `json:"description,omitempty"`
	Parts       []A2APart      `json:"parts"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

type A2ATask struct {
	ID        string         `json:"id"`
	ContextID string         `json:"contextId"`
	Status    A2ATaskStatus  `json:"status"`
	Artifacts []A2AArtifact  `json:"artifacts,omitempty"`
	History   []A2AMessage   `json:"history,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type A2AStatusUpdateEvent struct {
	TaskID    string        `json:"taskId"`
	ContextID string        `json:"contextId"`
	Status    A2ATaskStatus `json:"status"`
	Final     *bool         `json:"final,omitempty"` // Only populated for legacy v0.3 streams
}

type A2AArtifactUpdateEvent struct {
	TaskID    string      `json:"taskId"`
	ContextID string      `json:"contextId"`
	Artifact  A2AArtifact `json:"artifact"`
	Append    bool        `json:"append,omitempty"`
	LastChunk bool        `json:"lastChunk,omitempty"`
}

type A2AStreamEvent struct {
	StatusUpdate   *A2AStatusUpdateEvent   `json:"statusUpdate,omitempty"`
	ArtifactUpdate *A2AArtifactUpdateEvent `json:"artifactUpdate,omitempty"`
	Task           *A2ATask                `json:"task,omitempty"`
	Message        *A2AMessage             `json:"message,omitempty"`
}

type a2aSendConfig struct {
	AcceptedOutputModes []string `json:"acceptedOutputModes,omitempty"`
	ReturnImmediately   bool     `json:"returnImmediately,omitempty"`
	HistoryLength       *int     `json:"historyLength,omitempty"`
}

type a2aSendParams struct {
	Tenant        string         `json:"tenant,omitempty"`
	Message       A2AMessage     `json:"message"`
	Configuration *a2aSendConfig `json:"configuration,omitempty"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

type a2aTaskIDParams struct {
	Tenant        string `json:"tenant,omitempty"`
	ID            string `json:"id"`
	HistoryLength *int   `json:"historyLength,omitempty"`
}

type a2aListTasksParams struct {
	Tenant               string `json:"tenant,omitempty"`
	ContextID            string `json:"contextId,omitempty"`
	Status               string `json:"status,omitempty"`
	PageSize             int    `json:"pageSize,omitempty"`
	PageToken            string `json:"pageToken,omitempty"`
	HistoryLength        *int   `json:"historyLength,omitempty"`
	StatusTimestampAfter string `json:"statusTimestampAfter,omitempty"`
	IncludeArtifacts     bool   `json:"includeArtifacts,omitempty"`
}

type a2aListTasksResponse struct {
	Tasks         []*A2ATask `json:"tasks"`
	TotalSize     int        `json:"totalSize"`
	PageSize      int        `json:"pageSize"`
	NextPageToken string     `json:"nextPageToken,omitempty"`
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      any           `json:"id"`
	Result  any           `json:"result,omitempty"`
	Error   *jsonRPCError `json:"error,omitempty"`
}

func formatA2ATimestamp(t time.Time) string {
	return t.UTC().Format(a2aTimestampLayout)
}

func normalizeV1TaskState(state string) string {
	switch strings.TrimSpace(state) {
	case A2AStateSubmitted, "submitted":
		return A2AStateSubmitted
	case A2AStateWorking, "working":
		return A2AStateWorking
	case A2AStateCompleted, "completed":
		return A2AStateCompleted
	case A2AStateFailed, "failed":
		return A2AStateFailed
	case A2AStateCanceled, "canceled":
		return A2AStateCanceled
	case A2AStateInputRequired, "input-required":
		return A2AStateInputRequired
	case A2AStateRejected, "rejected":
		return A2AStateRejected
	case A2AStateAuthRequired, "auth-required":
		return A2AStateAuthRequired
	default:
		return strings.TrimSpace(state)
	}
}

func toLegacyTaskState(state string) string {
	switch normalizeV1TaskState(state) {
	case A2AStateSubmitted:
		return "submitted"
	case A2AStateWorking:
		return "working"
	case A2AStateCompleted:
		return "completed"
	case A2AStateFailed:
		return "failed"
	case A2AStateCanceled:
		return "canceled"
	case A2AStateInputRequired:
		return "input-required"
	case A2AStateRejected:
		return "rejected"
	case A2AStateAuthRequired:
		return "auth-required"
	default:
		return strings.TrimSpace(state)
	}
}

func normalizeV1Role(role string) string {
	switch strings.TrimSpace(role) {
	case A2ARoleAgent, "agent":
		return A2ARoleAgent
	case A2ARoleUser, "user", "":
		return A2ARoleUser
	default:
		return strings.TrimSpace(role)
	}
}

func toLegacyRole(role string) string {
	switch normalizeV1Role(role) {
	case A2ARoleAgent:
		return "agent"
	default:
		return "user"
	}
}

func normalizeTaskV1InPlace(t *A2ATask) {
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

func toLegacyTask(t *A2ATask) *A2ATask {
	if t == nil {
		return nil
	}
	cp := cloneA2ATask(t)
	cp.Status.State = toLegacyTaskState(cp.Status.State)
	if cp.Status.Message != nil {
		cp.Status.Message.Role = toLegacyRole(cp.Status.Message.Role)
	}
	for i := range cp.History {
		cp.History[i].Role = toLegacyRole(cp.History[i].Role)
	}
	return cp
}

func applyHistoryLength(t *A2ATask, historyLength *int) {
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

// ---------------------------------------------------------------------------
// AgentCard Discovery Handlers (A2A v1.0)
// ---------------------------------------------------------------------------

func (s *Server) handleAgentCard(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent shim not configured"})
		return
	}
	if !st.cfg.A2AEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "A2A protocol is disabled for this agent"})
		return
	}
	if strings.EqualFold(st.cfg.CardVisibility, "authenticated") {
		if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
			s.writeAuthError(w, r, status, msg)
			return
		}
	}
	extended := !strings.EqualFold(st.cfg.CardVisibility, "public")
	writeJSON(w, http.StatusOK, buildAgentCard(st.cfg, r, extended))
}

func (s *Server) handleExtendedAgentCard(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil {
		writeA2ARESTError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "agent shim not configured")
		return
	}
	if !st.cfg.A2AEnabled {
		writeA2ARESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		s.writeAuthError(w, r, status, msg)
		return
	}
	if !checkRESTA2AVersion(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, buildAgentCard(st.cfg, r, true))
}

func resolveAgentBaseURL(cfg agentspec.ShimConfig, r *http.Request) string {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.AgentURL), "/")
	if baseURL == "" && r != nil && r.Host != "" {
		scheme := "https"
		if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
			scheme = proto
		} else if r.TLS == nil {
			scheme = "http"
		}
		baseURL = scheme + "://" + r.Host
	}
	return baseURL
}

// handleOAuthProtectedResource serves RFC 9728 OAuth 2.0 Protected Resource Metadata so
// standard A2A clients (including `a2a auth login` and `--oauth auto`) can discover the
// Leaflow Run OAuth 2.0 Authorization Server automatically.
func (s *Server) handleOAuthProtectedResource(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeA2ARESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	issuer := strings.TrimRight(strings.TrimSpace(st.cfg.OAuthIssuer), "/")
	if issuer == "" {
		writeA2ARESTError(w, http.StatusNotFound, "NOT_FOUND", "OAuth 2.0 is not configured for this agent")
		return
	}
	baseURL := resolveAgentBaseURL(st.cfg, r)
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 baseURL,
		"authorization_servers":    []string{issuer},
		"scopes_supported":         []string{agenttoken.ScopeA2AInvoke, agenttoken.ScopeAgentAdmin},
		"bearer_methods_supported": []string{"header"},
	})
}

func buildAgentCard(cfg agentspec.ShimConfig, r *http.Request, extended bool) map[string]any {
	baseURL := resolveAgentBaseURL(cfg, r)

	skills := make([]map[string]any, 0, len(cfg.A2ASkills))
	if extended {
		for _, sk := range cfg.A2ASkills {
			tags := sk.Tags
			if tags == nil {
				tags = []string{}
			}
			entry := map[string]any{
				"id":          sk.ID,
				"name":        sk.Name,
				"description": sk.Description,
				"tags":        tags,
			}
			if len(sk.Examples) > 0 {
				entry["examples"] = sk.Examples
			}
			if len(sk.InputModes) > 0 {
				entry["inputModes"] = sk.InputModes
			}
			if len(sk.OutputModes) > 0 {
				entry["outputModes"] = sk.OutputModes
			}
			skills = append(skills, entry)
		}
	}

	desc := cfg.Description
	if desc == "" {
		desc = "Leaflow Managed Agent"
	}

	securitySchemes := map[string]any{
		"bearerAuth": map[string]any{
			"httpAuthSecurityScheme": map[string]string{
				"scheme":       "Bearer",
				"bearerFormat": "Leaflow Agent API Key (lfag_*) or Ed25519 Session Token",
				"description":  "Authenticate with a Leaflow Agent API Key (lfag_live_...) or Ed25519 Session Token via Authorization: Bearer <token>.",
			},
		},
		"apiKeyHeader": map[string]any{
			"apiKeySecurityScheme": map[string]string{
				"name":        "X-API-Key",
				"location":    "header",
				"description": "Authenticate with a Leaflow Agent API Key (lfag_live_...) via the X-API-Key header.",
			},
		},
	}
	securityRequirements := []map[string]any{
		{
			"schemes": map[string]any{
				"bearerAuth": map[string]any{},
			},
		},
		{
			"schemes": map[string]any{
				"apiKeyHeader": map[string]any{},
			},
		},
	}
	if issuer := strings.TrimRight(strings.TrimSpace(cfg.OAuthIssuer), "/"); issuer != "" {
		securitySchemes["oauth2Auth"] = map[string]any{
			"oauth2SecurityScheme": map[string]any{
				"description":       "Sign in interactively with Leaflow OAuth 2.0 (supports `a2a auth login` PKCE & `--device` Device Flow).",
				"oauth2MetadataUrl": issuer + "/.well-known/oauth-authorization-server",
				"flows": map[string]any{
					"authorizationCode": map[string]any{
						"authorizationUrl": issuer + "/oauth/authorize",
						"tokenUrl":         issuer + "/oauth/token",
						"pkceRequired":     true,
						"scopes": map[string]string{
							agenttoken.ScopeA2AInvoke:  "Invoke A2A protocol endpoints",
							agenttoken.ScopeAgentAdmin: "Manage OpenCode Harness sessions and tools",
						},
					},
				},
			},
		}
		securityRequirements = append(securityRequirements, map[string]any{
			"schemes": map[string]any{
				"oauth2Auth": map[string]any{
					"list": []string{agenttoken.ScopeA2AInvoke},
				},
			},
		})
	}

	card := map[string]any{
		"name":        cfg.Name,
		"description": desc,
		"version":     fmt.Sprintf("1.0.%d", cfg.ConfigGeneration),
		"provider": map[string]string{
			"organization": "Leaflow",
			"url":          "https://leaflow.cloud",
		},
		"supportedInterfaces": []map[string]any{
			{
				"url":             baseURL + "/a2a",
				"protocolBinding": "JSONRPC",
				"protocolVersion": "1.0",
			},
			{
				"url":             baseURL + "/v1",
				"protocolBinding": "HTTP+JSON",
				"protocolVersion": "1.0",
			},
		},
		"capabilities": map[string]any{
			"streaming":         true,
			"pushNotifications": false,
			"extendedAgentCard": true,
		},
		"defaultInputModes":    []string{"text/plain", "application/json"},
		"defaultOutputModes":   []string{"text/plain", "application/json"},
		"skills":               skills,
		"securitySchemes":      securitySchemes,
		"securityRequirements": securityRequirements,
	}
	return card
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 Endpoint (`POST /a2a`)
// ---------------------------------------------------------------------------

func (s *Server) handleA2ARPC(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent shim not configured"})
		return
	}
	if !st.cfg.A2AEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "A2A protocol is disabled for this agent"})
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		s.writeAuthError(w, r, status, msg)
		return
	}
	if ver := strings.TrimSpace(r.Header.Get("A2A-Version")); ver != "" && !isSupportedA2AVersion(ver) {
		writeRPCErrorWithReason(w, nil, -32009, "VERSION_NOT_SUPPORTED", "unsupported A2A protocol version: "+ver)
		return
	}

	var req jsonRPCRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      nil,
			Error:   &jsonRPCError{Code: -32700, Message: "Parse error: " + err.Error()},
		})
		return
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		writeJSON(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32600, Message: "Invalid JSON-RPC version; expected 2.0"},
		})
		return
	}

	switch req.Method {
	case "SendMessage":
		var params a2aSendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		task, err := s.dispatchA2ASend(r.Context(), st.cfg, params)
		if err != nil {
			writeRPCError(w, req.ID, -32000, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  A2AStreamEvent{Task: task},
		})

	case "message/send":
		var params a2aSendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		task, err := s.dispatchA2ASend(r.Context(), st.cfg, params)
		if err != nil {
			writeRPCError(w, req.ID, -32000, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  toLegacyTask(task),
		})

	case "SendStreamingMessage":
		var params a2aSendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		s.executeA2AStream(w, r, st.cfg, params, true, false, req.ID)

	case "message/stream":
		var params a2aSendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		s.executeA2AStream(w, r, st.cfg, params, true, true, req.ID)

	case "GetTask":
		var params a2aTaskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		task, ok := s.state.GetTask(strings.TrimSpace(params.ID))
		if !ok {
			writeRPCErrorWithReason(w, req.ID, -32001, "TASK_NOT_FOUND", "Task not found")
			return
		}
		normalizeTaskV1InPlace(task)
		applyHistoryLength(task, params.HistoryLength)
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: task})

	case "tasks/get":
		var params a2aTaskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		task, ok := s.state.GetTask(strings.TrimSpace(params.ID))
		if !ok {
			writeRPCErrorWithReason(w, req.ID, -32001, "TASK_NOT_FOUND", "Task not found")
			return
		}
		applyHistoryLength(task, params.HistoryLength)
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: toLegacyTask(task)})

	case "ListTasks":
		var params a2aListTasksParams
		if len(req.Params) > 0 && string(req.Params) != "null" {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: "+err.Error())
				return
			}
		}
		resp, err := s.listA2ATasks(params)
		if err != nil {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: resp})

	case "CancelTask":
		var params a2aTaskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		task, err := s.cancelA2ATask(r.Context(), strings.TrimSpace(params.ID))
		if err != nil {
			if errors.Is(err, errTaskNotCancelable) {
				writeRPCErrorWithReason(w, req.ID, -32002, "TASK_NOT_CANCELABLE", err.Error())
				return
			}
			writeRPCErrorWithReason(w, req.ID, -32001, "TASK_NOT_FOUND", err.Error())
			return
		}
		normalizeTaskV1InPlace(task)
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: task})

	case "tasks/cancel":
		var params a2aTaskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		task, err := s.cancelA2ATask(r.Context(), strings.TrimSpace(params.ID))
		if err != nil {
			if errors.Is(err, errTaskNotCancelable) {
				writeRPCErrorWithReason(w, req.ID, -32002, "TASK_NOT_CANCELABLE", err.Error())
				return
			}
			writeRPCErrorWithReason(w, req.ID, -32001, "TASK_NOT_FOUND", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: toLegacyTask(task)})

	case "SubscribeToTask":
		var params a2aTaskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		s.executeA2ASubscribeTask(w, r, strings.TrimSpace(params.ID), true, req.ID)

	case "CreateTaskPushNotificationConfig", "GetTaskPushNotificationConfig", "ListTaskPushNotificationConfigs", "DeleteTaskPushNotificationConfig",
		"tasks/pushNotificationConfig/set", "tasks/pushNotificationConfig/get", "tasks/pushNotificationConfig/list", "tasks/pushNotificationConfig/delete":
		writeRPCErrorWithReason(w, req.ID, -32003, "PUSH_NOTIFICATION_NOT_SUPPORTED", "push notifications are not supported by this agent")

	case "GetExtendedAgentCard", "agent/getAuthenticatedExtendedCard":
		writeJSON(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  buildAgentCard(st.cfg, r, true),
		})

	default:
		writeRPCErrorWithReason(w, req.ID, -32601, "METHOD_NOT_FOUND", "Method not found: "+req.Method)
	}
}

func isSupportedA2AVersion(ver string) bool {
	return ver == "1.0" || strings.HasPrefix(ver, "1.0.") || ver == "0.3" || strings.HasPrefix(ver, "0.3.")
}

func a2aErrorDetails(reason string) []map[string]any {
	if reason == "" {
		return nil
	}
	return []map[string]any{
		{
			"@type":  "type.googleapis.com/google.rpc.ErrorInfo",
			"reason": reason,
			"domain": "a2a-protocol.org",
		},
	}
}

func writeRPCError(w http.ResponseWriter, id any, code int, msg string) {
	writeJSON(w, http.StatusOK, jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: code, Message: msg},
	})
}

func writeRPCErrorWithReason(w http.ResponseWriter, id any, code int, reason, msg string) {
	writeJSON(w, http.StatusOK, jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: code, Message: msg, Data: a2aErrorDetails(reason)},
	})
}

func writeA2ARESTError(w http.ResponseWriter, httpStatus int, grpcStatus, msg string) {
	writeA2ARESTErrorWithReason(w, httpStatus, grpcStatus, "", msg)
}

func writeA2ARESTErrorWithReason(w http.ResponseWriter, httpStatus int, grpcStatus, reason, msg string) {
	errObj := map[string]any{
		"code":    httpStatus,
		"status":  grpcStatus,
		"message": msg,
	}
	if details := a2aErrorDetails(reason); len(details) > 0 {
		errObj["details"] = details
	}
	writeJSON(w, httpStatus, map[string]any{"error": errObj})
}

func (s *Server) handleA2ARESTPushConfigUnsupported(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeA2ARESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "UNSUPPORTED_OPERATION", "A2A protocol is disabled for this agent")
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		s.writeAuthError(w, r, status, msg)
		return
	}
	writeA2ARESTErrorWithReason(w, http.StatusBadRequest, "FAILED_PRECONDITION", "PUSH_NOTIFICATION_NOT_SUPPORTED", "push notifications are not supported by this agent")
}

// ---------------------------------------------------------------------------
// HTTP/REST A2A v1.0 Bindings (`/v1/message:send`, `/v1/message:stream`, `/v1/tasks...`)
// ---------------------------------------------------------------------------

func checkRESTA2AVersion(w http.ResponseWriter, r *http.Request) bool {
	if ver := strings.TrimSpace(r.Header.Get("A2A-Version")); ver != "" && !isSupportedA2AVersion(ver) {
		writeA2ARESTErrorWithReason(w, http.StatusBadRequest, "FAILED_PRECONDITION", "VERSION_NOT_SUPPORTED", "unsupported A2A protocol version: "+ver)
		return false
	}
	return true
}

func (s *Server) handleA2ARESTSend(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeA2ARESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		s.writeAuthError(w, r, status, msg)
		return
	}
	if !checkRESTA2AVersion(w, r) {
		return
	}
	var params a2aSendParams
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&params); err != nil {
		writeA2ARESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid request body: "+err.Error())
		return
	}
	task, err := s.dispatchA2ASend(r.Context(), st.cfg, params)
	if err != nil {
		writeA2ARESTError(w, http.StatusBadGateway, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, A2AStreamEvent{Task: task})
}

func (s *Server) handleA2ARESTStream(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeA2ARESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		s.writeAuthError(w, r, status, msg)
		return
	}
	if !checkRESTA2AVersion(w, r) {
		return
	}
	var params a2aSendParams
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&params); err != nil {
		writeA2ARESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid request body: "+err.Error())
		return
	}
	s.executeA2AStream(w, r, st.cfg, params, false, false, nil)
}

func (s *Server) handleA2ARESTListTasks(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeA2ARESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		s.writeAuthError(w, r, status, msg)
		return
	}
	if !checkRESTA2AVersion(w, r) {
		return
	}
	q := r.URL.Query()
	params := a2aListTasksParams{
		ContextID:            strings.TrimSpace(q.Get("contextId")),
		Status:               strings.TrimSpace(q.Get("status")),
		PageToken:            strings.TrimSpace(q.Get("pageToken")),
		StatusTimestampAfter: strings.TrimSpace(q.Get("statusTimestampAfter")),
		IncludeArtifacts:     strings.EqualFold(strings.TrimSpace(q.Get("includeArtifacts")), "true"),
	}
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			writeA2ARESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid pageSize")
			return
		}
		params.PageSize = n
	}
	if raw := strings.TrimSpace(q.Get("historyLength")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeA2ARESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid historyLength")
			return
		}
		params.HistoryLength = &n
	}
	resp, err := s.listA2ATasks(params)
	if err != nil {
		writeA2ARESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleA2ARESTGetTask(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeA2ARESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		s.writeAuthError(w, r, status, msg)
		return
	}
	if !checkRESTA2AVersion(w, r) {
		return
	}
	taskID := strings.TrimSpace(r.PathValue("task_id"))
	task, ok := s.state.GetTask(taskID)
	if !ok {
		writeA2ARESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "TASK_NOT_FOUND", "task not found")
		return
	}
	normalizeTaskV1InPlace(task)
	if raw := strings.TrimSpace(r.URL.Query().Get("historyLength")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			applyHistoryLength(task, &n)
		}
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) handleA2ARESTTaskAction(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeA2ARESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		s.writeAuthError(w, r, status, msg)
		return
	}
	if !checkRESTA2AVersion(w, r) {
		return
	}
	raw := strings.TrimSpace(r.PathValue("task_id"))
	taskID, action, hasAction := strings.Cut(raw, ":")
	taskID = strings.TrimSpace(taskID)
	if !hasAction || taskID == "" {
		writeA2ARESTError(w, http.StatusNotFound, "NOT_FOUND", "unsupported task action")
		return
	}
	switch action {
	case "cancel":
		task, err := s.cancelA2ATask(r.Context(), taskID)
		if err != nil {
			if errors.Is(err, errTaskNotCancelable) {
				writeA2ARESTErrorWithReason(w, http.StatusBadRequest, "FAILED_PRECONDITION", "TASK_NOT_CANCELABLE", err.Error())
				return
			}
			writeA2ARESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "TASK_NOT_FOUND", err.Error())
			return
		}
		normalizeTaskV1InPlace(task)
		writeJSON(w, http.StatusOK, task)
	case "subscribe":
		s.executeA2ASubscribeTask(w, r, taskID, false, nil)
	default:
		writeA2ARESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "METHOD_NOT_FOUND", "unsupported task action")
	}
}

func (s *Server) listA2ATasks(params a2aListTasksParams) (*a2aListTasksResponse, error) {
	pageSize := params.PageSize
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 100 {
		pageSize = 100
	}
	offset := 0
	if params.PageToken != "" {
		parsed, err := strconv.Atoi(params.PageToken)
		if err != nil || parsed < 0 {
			return nil, fmt.Errorf("invalid pageToken")
		}
		offset = parsed
	}
	var after *time.Time
	if params.StatusTimestampAfter != "" {
		ts, err := time.Parse(time.RFC3339Nano, params.StatusTimestampAfter)
		if err != nil {
			return nil, fmt.Errorf("invalid statusTimestampAfter: %w", err)
		}
		after = &ts
	}

	tasks, total := s.state.ListTasks(A2AListTasksFilter{
		ContextID:            params.ContextID,
		Status:               params.Status,
		PageSize:             pageSize,
		Offset:               offset,
		HistoryLength:        params.HistoryLength,
		StatusTimestampAfter: after,
		IncludeArtifacts:     params.IncludeArtifacts,
	})
	nextToken := ""
	if offset+len(tasks) < total {
		nextToken = strconv.Itoa(offset + len(tasks))
	}
	return &a2aListTasksResponse{
		Tasks:         tasks,
		TotalSize:     total,
		PageSize:      pageSize,
		NextPageToken: nextToken,
	}, nil
}

// ---------------------------------------------------------------------------
// Core A2A -> OpenCode v2 Bridge Execution
// ---------------------------------------------------------------------------

func (s *Server) ensureContextSession(ctx context.Context, cfg agentspec.ShimConfig, contextID string) (*ContextBinding, error) {
	if existing, ok := s.state.GetContext(contextID); ok && existing.SessionID != "" {
		return existing, nil
	}
	dir, err := resolveWorkspaceDir(cfg, contextID)
	if err != nil {
		return nil, err
	}
	title := "A2A " + contextID
	if len(title) > 64 {
		title = title[:64]
	}
	sess, err := s.opencode.CreateSession(ctx, title, dir)
	if err != nil {
		return nil, err
	}
	binding := ContextBinding{
		ContextID: contextID,
		SessionID: sess.ID,
		Directory: dir,
	}
	s.state.PutContext(binding)
	return &binding, nil
}

func prepareInboundPrompt(cfg agentspec.ShimConfig, sessionDir string, msg A2AMessage) (string, []OCFileAttachment, error) {
	var textParts []string
	var files []OCFileAttachment

	for idx, p := range msg.Parts {
		if txt := strings.TrimSpace(p.TextValue()); txt != "" {
			textParts = append(textParts, p.TextValue())
		}
		if p.Data != nil {
			if rawJSON, err := json.MarshalIndent(p.Data, "", "  "); err == nil && string(rawJSON) != "null" {
				textParts = append(textParts, string(rawJSON))
			}
		}
		// Handle A2A v1.0 raw base64 attachment.
		if strings.TrimSpace(p.Raw) != "" {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.Raw))
			if err != nil {
				return "", nil, fmt.Errorf("decode file part %d: %w", idx, err)
			}
			fname := p.Filename
			if fname == "" {
				fname = fmt.Sprintf("part-%d.bin", idx)
			}
			uri, err := saveInboundA2AFile(sessionDir, cfg.DataRootDir, fname, decoded)
			if err != nil {
				return "", nil, err
			}
			files = append(files, OCFileAttachment{URI: uri, Name: fname})
		} else if p.File != nil && strings.TrimSpace(p.File.Bytes) != "" {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.File.Bytes))
			if err != nil {
				return "", nil, fmt.Errorf("decode legacy file part %d: %w", idx, err)
			}
			fname := p.File.Name
			if fname == "" {
				fname = fmt.Sprintf("part-%d.bin", idx)
			}
			uri, err := saveInboundA2AFile(sessionDir, cfg.DataRootDir, fname, decoded)
			if err != nil {
				return "", nil, err
			}
			files = append(files, OCFileAttachment{URI: uri, Name: fname})
		} else if strings.TrimSpace(p.URL) != "" {
			textParts = append(textParts, fmt.Sprintf("[Attached URL: %s]", strings.TrimSpace(p.URL)))
		}
	}

	promptText := strings.TrimSpace(strings.Join(textParts, "\n\n"))
	if promptText == "" && len(files) > 0 {
		promptText = "Please inspect the attached files."
	}
	if promptText == "" {
		return "", nil, fmt.Errorf("message contains no text, data, or file parts")
	}
	return promptText, files, nil
}

func (s *Server) initTask(cfg agentspec.ShimConfig, params a2aSendParams, initialState string) (*A2ATask, A2AMessage, error) {
	msg := params.Message
	if strings.TrimSpace(msg.MessageID) == "" {
		msg.MessageID = "msg_" + uuid.Must(uuid.NewV7()).String()
	}
	msg.Role = normalizeV1Role(msg.Role)

	contextID := strings.TrimSpace(msg.ContextID)
	if contextID == "" {
		contextID = "ctx_" + uuid.Must(uuid.NewV7()).String()
	}
	msg.ContextID = contextID

	taskID := strings.TrimSpace(msg.TaskID)
	if taskID == "" {
		taskID = "task_" + uuid.Must(uuid.NewV7()).String()
	}
	msg.TaskID = taskID

	if initialState == "" {
		initialState = A2AStateSubmitted
	}
	nowTS := formatA2ATimestamp(s.now())
	task := &A2ATask{
		ID:        taskID,
		ContextID: contextID,
		Status: A2ATaskStatus{
			State:     initialState,
			Timestamp: nowTS,
		},
		History: []A2AMessage{msg},
		Metadata: map[string]any{
			"agent_id": cfg.AgentID,
		},
	}
	if existing, inserted := s.state.CreateTaskIfAbsent(task); !inserted {
		return nil, A2AMessage{}, fmt.Errorf("task id %q already exists (context=%s)", taskID, existing.ContextID)
	}
	return task, msg, nil
}

func (s *Server) dispatchA2ASend(ctx context.Context, cfg agentspec.ShimConfig, params a2aSendParams) (*A2ATask, error) {
	if params.Configuration != nil && params.Configuration.ReturnImmediately {
		task, msg, err := s.initTask(cfg, params, A2AStateSubmitted)
		if err != nil {
			return nil, err
		}
		snapshot := cloneA2ATask(task)
		if params.Configuration != nil {
			applyHistoryLength(snapshot, params.Configuration.HistoryLength)
		}
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			defer cancel()
			_, _ = s.runInitializedTask(bgCtx, cfg, task, msg)
		}()
		return snapshot, nil
	}

	task, err := s.executeA2ASend(ctx, cfg, params)
	if err != nil {
		return nil, err
	}
	if params.Configuration != nil {
		applyHistoryLength(task, params.Configuration.HistoryLength)
	}
	return task, nil
}

func (s *Server) executeA2ASend(ctx context.Context, cfg agentspec.ShimConfig, params a2aSendParams) (*A2ATask, error) {
	task, msg, err := s.initTask(cfg, params, A2AStateWorking)
	if err != nil {
		return nil, err
	}
	return s.runInitializedTask(ctx, cfg, task, msg)
}

func (s *Server) runInitializedTask(ctx context.Context, cfg agentspec.ShimConfig, task *A2ATask, msg A2AMessage) (*A2ATask, error) {
	unlock, lockErr := s.lockContext(ctx, task.ContextID)
	if lockErr != nil {
		s.finalizeTask(task, A2AStateCanceled, "", "request canceled while waiting for context lock")
		return nil, lockErr
	}
	defer unlock()

	task.Status = A2ATaskStatus{
		State:     A2AStateWorking,
		Timestamp: formatA2ATimestamp(s.now()),
	}
	s.state.PutTask(task)

	binding, err := s.ensureContextSession(ctx, cfg, task.ContextID)
	if err != nil {
		s.finalizeTask(task, A2AStateFailed, "", err.Error())
		return nil, err
	}
	task.Metadata["session_id"] = binding.SessionID
	task.Metadata["workspace_dir"] = binding.Directory

	promptText, files, err := prepareInboundPrompt(cfg, binding.Directory, msg)
	if err != nil {
		s.finalizeTask(task, A2AStateFailed, "", err.Error())
		return nil, err
	}
	s.state.PutTask(task)

	if err := s.opencode.SendPrompt(ctx, binding.SessionID, promptText, files); err != nil {
		s.finalizeTask(task, A2AStateFailed, "", err.Error())
		return task, nil
	}
	if err := s.opencode.WaitSession(ctx, binding.SessionID); err != nil {
		if ctx.Err() != nil {
			intCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = s.opencode.InterruptSession(intCtx, binding.SessionID)
			cancel()
			s.finalizeTask(task, A2AStateCanceled, "", "request canceled by caller")
			return task, nil
		}
		s.finalizeTask(task, A2AStateFailed, "", err.Error())
		return task, nil
	}

	msgs, err := s.opencode.ListMessages(ctx, binding.SessionID, 25)
	if err != nil {
		s.finalizeTask(task, A2AStateFailed, "", err.Error())
		return task, nil
	}
	replyText, errMsg, outcome := extractLatestTurnReply(msgs)
	state := A2AStateCompleted
	switch outcome {
	case "failed":
		state = A2AStateFailed
	case "interrupted":
		state = A2AStateCanceled
	default:
		if errMsg != "" && replyText == "" {
			state = A2AStateFailed
		}
	}
	s.finalizeTask(task, state, replyText, errMsg)
	return task, nil
}

func (s *Server) executeA2AStream(
	w http.ResponseWriter,
	r *http.Request,
	cfg agentspec.ShimConfig,
	params a2aSendParams,
	wrapJSONRPC bool,
	legacyV0 bool,
	rpcID any,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeA2ARESTError(w, http.StatusInternalServerError, "INTERNAL", "streaming unsupported")
		return
	}

	task, msg, err := s.initTask(cfg, params, A2AStateSubmitted)
	if err != nil {
		if wrapJSONRPC {
			writeRPCErrorWithReason(w, rpcID, -32602, "INVALID_PARAMS", err.Error())
		} else {
			writeA2ARESTErrorWithReason(w, http.StatusConflict, "ALREADY_EXISTS", "INVALID_PARAMS", err.Error())
		}
		return
	}
	unlock, lockErr := s.lockContext(r.Context(), task.ContextID)
	if lockErr != nil {
		s.finalizeTask(task, A2AStateCanceled, "", "request canceled while waiting for context lock")
		if wrapJSONRPC {
			writeRPCError(w, rpcID, -32000, lockErr.Error())
		} else {
			writeA2ARESTError(w, http.StatusRequestTimeout, "DEADLINE_EXCEEDED", lockErr.Error())
		}
		return
	}
	defer unlock()

	binding, err := s.ensureContextSession(r.Context(), cfg, task.ContextID)
	if err != nil {
		if wrapJSONRPC {
			writeRPCError(w, rpcID, -32000, err.Error())
		} else {
			writeA2ARESTError(w, http.StatusBadGateway, "INTERNAL", err.Error())
		}
		return
	}
	task.Metadata["session_id"] = binding.SessionID
	task.Metadata["workspace_dir"] = binding.Directory

	promptText, files, err := prepareInboundPrompt(cfg, binding.Directory, msg)
	if err != nil {
		if wrapJSONRPC {
			writeRPCError(w, rpcID, -32602, err.Error())
		} else {
			writeA2ARESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		}
		return
	}
	s.state.PutTask(task)

	// Subscribe to OpenCode /api/event BEFORE sending the prompt so early deltas are never missed.
	evStream, subErr := s.opencode.SubscribeEvents(r.Context())

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	emit := func(ev A2AStreamEvent) {
		if legacyV0 && ev.StatusUpdate != nil {
			stCopy := ev.StatusUpdate.Status
			stCopy.State = toLegacyTaskState(stCopy.State)
			if stCopy.Message != nil {
				mCopy := *stCopy.Message
				mCopy.Role = toLegacyRole(mCopy.Role)
				stCopy.Message = &mCopy
			}
			su := *ev.StatusUpdate
			su.Status = stCopy
			ev.StatusUpdate = &su
		}
		var payload any = ev
		if wrapJSONRPC {
			payload = jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      rpcID,
				Result:  ev,
			}
		}
		raw, mErr := json.Marshal(payload)
		if mErr != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
		flusher.Flush()
	}

	emitStatus := func(status A2ATaskStatus, final bool) {
		su := &A2AStatusUpdateEvent{
			TaskID:    task.ID,
			ContextID: task.ContextID,
			Status:    status,
		}
		if legacyV0 {
			su.Final = boolPtr(final)
		}
		emit(A2AStreamEvent{StatusUpdate: su})
	}

	// Per A2A v1.0 spec, emit the initial submitted Task first so streaming clients
	// immediately receive taskId, contextId, and initial history, then emit working statusUpdate.
	if !legacyV0 {
		emit(A2AStreamEvent{Task: cloneA2ATask(task)})
	}
	task.Status = A2ATaskStatus{
		State:     A2AStateWorking,
		Timestamp: formatA2ATimestamp(s.now()),
	}
	s.state.PutTask(task)
	emitStatus(task.Status, false)

	artifactID := "art_" + uuid.Must(uuid.NewV7()).String()

	if subErr != nil {
		// Graceful fallback when /api/event is unavailable: send + wait + emit single artifact.
		if err := s.opencode.SendPrompt(r.Context(), binding.SessionID, promptText, files); err != nil {
			s.finalizeTask(task, A2AStateFailed, "", err.Error())
			emitStatus(task.Status, true)
			return
		}
		if err := s.opencode.WaitSession(r.Context(), binding.SessionID); err != nil {
			s.finalizeTask(task, A2AStateFailed, "", err.Error())
			emitStatus(task.Status, true)
			return
		}
		msgs, _ := s.opencode.ListMessages(r.Context(), binding.SessionID, 25)
		replyText, errMsg, outcome := extractLatestTurnReply(msgs)
		if replyText != "" {
			emit(A2AStreamEvent{
				ArtifactUpdate: &A2AArtifactUpdateEvent{
					TaskID:    task.ID,
					ContextID: task.ContextID,
					Artifact: A2AArtifact{
						ArtifactID: artifactID,
						Name:       "response",
						Parts:      []A2APart{newTextPart(replyText)},
					},
					Append:    false,
					LastChunk: true,
				},
			})
		}
		finalState := A2AStateCompleted
		if outcome == "failed" || (errMsg != "" && replyText == "") {
			finalState = A2AStateFailed
		} else if outcome == "interrupted" {
			finalState = A2AStateCanceled
		}
		s.finalizeTask(task, finalState, replyText, errMsg)
		emitStatus(task.Status, true)
		return
	}
	defer evStream.Close()

	// Fire prompt right after event stream is attached.
	if err := s.opencode.SendPrompt(r.Context(), binding.SessionID, promptText, files); err != nil {
		s.finalizeTask(task, A2AStateFailed, "", err.Error())
		emitStatus(task.Status, true)
		return
	}

	var acc strings.Builder
	emittedAny := false
	finalState := A2AStateFailed
	finalErr := "event stream terminated before execution completed"
	sawTerminal := false

	for {
		ev, err := evStream.Next()
		if err != nil {
			if r.Context().Err() != nil {
				finalState = A2AStateCanceled
				finalErr = "client disconnected"
				_, _ = s.opencode.InterruptSession(context.Background(), binding.SessionID)
			} else if err != io.EOF {
				finalState = A2AStateFailed
				finalErr = err.Error()
			}
			break
		}
		if ev == nil || ev.Type == "server.connected" {
			continue
		}
		var body struct {
			SessionID string          `json:"sessionID"`
			Delta     string          `json:"delta"`
			Text      string          `json:"text"`
			Error     *OCSessionError `json:"error"`
		}
		if json.Unmarshal(ev.Data, &body) != nil {
			continue
		}
		// Require strict sessionID match so empty/other session events never cross-talk.
		if body.SessionID != binding.SessionID {
			continue
		}

		switch ev.Type {
		case "session.text.delta":
			if body.Delta != "" {
				acc.WriteString(body.Delta)
				emit(A2AStreamEvent{
					ArtifactUpdate: &A2AArtifactUpdateEvent{
						TaskID:    task.ID,
						ContextID: task.ContextID,
						Artifact: A2AArtifact{
							ArtifactID: artifactID,
							Name:       "response",
							Parts:      []A2APart{newTextPart(body.Delta)},
						},
						Append:    emittedAny,
						LastChunk: false,
					},
				})
				emittedAny = true
			}
		case "session.text.ended":
			if !emittedAny && body.Text != "" {
				acc.WriteString(body.Text)
				emit(A2AStreamEvent{
					ArtifactUpdate: &A2AArtifactUpdateEvent{
						TaskID:    task.ID,
						ContextID: task.ContextID,
						Artifact: A2AArtifact{
							ArtifactID: artifactID,
							Name:       "response",
							Parts:      []A2APart{newTextPart(body.Text)},
						},
						Append:    false,
						LastChunk: false,
					},
				})
				emittedAny = true
			}
		case "session.step.failed":
			if body.Error != nil {
				finalErr = body.Error.String()
			}
		case "session.execution.succeeded":
			finalState = A2AStateCompleted
			finalErr = ""
			sawTerminal = true
			goto finished
		case "session.execution.failed":
			finalState = A2AStateFailed
			if body.Error != nil {
				finalErr = body.Error.String()
			}
			sawTerminal = true
			goto finished
		case "session.execution.interrupted":
			finalState = A2AStateCanceled
			finalErr = ""
			sawTerminal = true
			goto finished
		}
	}

finished:
	if !sawTerminal && finalState == A2AStateFailed {
		_, _ = s.opencode.InterruptSession(context.Background(), binding.SessionID)
	}
	fullText := acc.String()
	// If stream ended cleanly with no deltas (e.g., cached or fast completion), fetch final reply.
	if fullText == "" && finalState == A2AStateCompleted {
		if msgs, err := s.opencode.ListMessages(r.Context(), binding.SessionID, 20); err == nil {
			replyText, errMsg, _ := extractLatestTurnReply(msgs)
			fullText = replyText
			if errMsg != "" && finalErr == "" {
				finalErr = errMsg
			}
			if fullText != "" {
				emit(A2AStreamEvent{
					ArtifactUpdate: &A2AArtifactUpdateEvent{
						TaskID:    task.ID,
						ContextID: task.ContextID,
						Artifact: A2AArtifact{
							ArtifactID: artifactID,
							Name:       "response",
							Parts:      []A2APart{newTextPart(fullText)},
						},
						Append:    false,
						LastChunk: true,
					},
				})
			}
		}
	} else if emittedAny {
		// Emit explicit empty-text closing chunk (`{"text":""}`) so streaming A2A clients know artifact is complete.
		emit(A2AStreamEvent{
			ArtifactUpdate: &A2AArtifactUpdateEvent{
				TaskID:    task.ID,
				ContextID: task.ContextID,
				Artifact: A2AArtifact{
					ArtifactID: artifactID,
					Name:       "response",
					Parts:      []A2APart{newTextPart("")},
				},
				Append:    true,
				LastChunk: true,
			},
		})
	}

	s.finalizeTask(task, finalState, fullText, finalErr)
	emitStatus(task.Status, true)
}

func (s *Server) executeA2ASubscribeTask(
	w http.ResponseWriter,
	r *http.Request,
	taskID string,
	wrapJSONRPC bool,
	rpcID any,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeA2ARESTError(w, http.StatusInternalServerError, "INTERNAL", "streaming unsupported")
		return
	}
	task, exists := s.state.GetTask(taskID)
	if !exists {
		if wrapJSONRPC {
			writeRPCErrorWithReason(w, rpcID, -32001, "TASK_NOT_FOUND", "Task not found")
		} else {
			writeA2ARESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "TASK_NOT_FOUND", "task not found")
		}
		return
	}
	normalizeTaskV1InPlace(task)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	emit := func(ev A2AStreamEvent) {
		var payload any = ev
		if wrapJSONRPC {
			payload = jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      rpcID,
				Result:  ev,
			}
		}
		raw, mErr := json.Marshal(payload)
		if mErr != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
		flusher.Flush()
	}

	// Per A2A v1.0 spec, SubscribeToTask emits the current Task snapshot first.
	emit(A2AStreamEvent{Task: task})
	if isTerminalTaskState(task.Status.State) {
		return
	}

	lastState := task.Status.State
	lastTS := task.Status.Timestamp
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			cur, ok := s.state.GetTask(taskID)
			if !ok {
				return
			}
			normalizeTaskV1InPlace(cur)
			if cur.Status.State != lastState || cur.Status.Timestamp != lastTS {
				lastState = cur.Status.State
				lastTS = cur.Status.Timestamp
				for _, art := range cur.Artifacts {
					emit(A2AStreamEvent{
						ArtifactUpdate: &A2AArtifactUpdateEvent{
							TaskID:    cur.ID,
							ContextID: cur.ContextID,
							Artifact:  art,
							Append:    false,
							LastChunk: true,
						},
					})
				}
				emit(A2AStreamEvent{
					StatusUpdate: &A2AStatusUpdateEvent{
						TaskID:    cur.ID,
						ContextID: cur.ContextID,
						Status:    cur.Status,
					},
				})
				if isTerminalTaskState(cur.Status.State) {
					return
				}
			}
		}
	}
}

func (s *Server) finalizeTask(task *A2ATask, state, replyText, errMsg string) {
	nowTS := formatA2ATimestamp(s.now())
	v1State := normalizeV1TaskState(state)
	var statusMsg *A2AMessage
	if replyText != "" {
		statusMsg = &A2AMessage{
			MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
			Role:      A2ARoleAgent,
			ContextID: task.ContextID,
			TaskID:    task.ID,
			Parts:     []A2APart{newTextPart(replyText)},
		}
		task.Artifacts = []A2AArtifact{
			{
				ArtifactID: "art_" + uuid.Must(uuid.NewV7()).String(),
				Name:       "response",
				Parts:      []A2APart{newTextPart(replyText)},
			},
		}
		task.History = append(task.History, *statusMsg)
	} else if errMsg != "" {
		statusMsg = &A2AMessage{
			MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
			Role:      A2ARoleAgent,
			ContextID: task.ContextID,
			TaskID:    task.ID,
			Parts:     []A2APart{newTextPart(errMsg)},
		}
	}
	task.Status = A2ATaskStatus{
		State:     v1State,
		Message:   statusMsg,
		Timestamp: nowTS,
	}
	s.state.PutTask(task)
}

func (s *Server) cancelA2ATask(ctx context.Context, taskID string) (*A2ATask, error) {
	nowTS := formatA2ATimestamp(s.now())
	task, transitioned, exists := s.state.CancelTask(taskID, nowTS)
	if !exists {
		return nil, errTaskNotFound
	}
	if !transitioned {
		// Per A2A v1.0 spec, a terminal task cannot be canceled (TASK_NOT_CANCELABLE / -32002).
		return nil, errTaskNotCancelable
	}
	if sessID, ok := task.Metadata["session_id"].(string); ok && sessID != "" {
		_, _ = s.opencode.InterruptSession(ctx, sessID)
	}
	return task, nil
}
