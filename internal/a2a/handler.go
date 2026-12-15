package a2a

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/LeaflowNET/run-agent/internal/auth"
	"github.com/LeaflowNET/run-agent/internal/config"
	"github.com/LeaflowNET/run-agent/internal/opencode"
)

type HandlerOptions struct {
	Config            *config.Reloader
	Auth              *auth.Authenticator
	OpenCode          *opencode.Client
	StatePath         string
	Logger            *slog.Logger
	Clock             func() time.Time
	EventHubIdleGrace time.Duration
	PushOptions       *PushDispatcherOptions
}

// Handler serves all A2A v1.0 (+ legacy v0.3) HTTP endpoints: AgentCard discovery,
// JSON-RPC 2.0 (/a2a), HTTP+JSON REST (/v1/*), SSE streaming, and webhook push configs.
type Handler struct {
	config   *config.Reloader
	auth     *auth.Authenticator
	opencode *opencode.Client
	state    *StateStore
	push     *PushDispatcher
	runtime  *Runtime
	logger   *slog.Logger
	clock    func() time.Time
}

func NewHandler(opts HandlerOptions) *Handler {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	statePath := strings.TrimSpace(opts.StatePath)
	if statePath == "" && opts.Config != nil {
		if snap := opts.Config.Snapshot(); snap != nil {
			statePath = filepath.Join(snap.Config.DataRootDir, ".leaflow", "a2a_state.json")
		}
	}
	pushOpts := PushDispatcherOptions{Logger: logger}
	if opts.PushOptions != nil {
		pushOpts = *opts.PushOptions
		if pushOpts.Logger == nil {
			pushOpts.Logger = logger
		}
	}
	state := NewStateStore(statePath)
	push := NewPushDispatcher(pushOpts)
	rt := newRuntime(opts.Config, opts.OpenCode, state, push, opts.EventHubIdleGrace, opts.Clock, logger)
	return &Handler{
		config:   opts.Config,
		auth:     opts.Auth,
		opencode: opts.OpenCode,
		state:    state,
		push:     push,
		runtime:  rt,
		logger:   logger,
		clock:    opts.Clock,
	}
}

// RegisterRoutes mounts all A2A discovery, JSON-RPC 2.0, and HTTP+JSON REST routes onto mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	// A2A v1.0 Discovery & RFC 9728 OAuth 2.0 Protected Resource Metadata.
	mux.HandleFunc("GET /.well-known/agent-card.json", h.handleAgentCard)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", h.handleOAuthProtectedResource)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/{rest...}", h.handleOAuthProtectedResource)
	mux.HandleFunc("GET /v1/extendedAgentCard", h.handleExtendedAgentCard)
	mux.HandleFunc("GET /a2a/extended-card", h.handleExtendedAgentCard)

	// A2A v1.0 JSON-RPC 2.0 endpoint.
	mux.HandleFunc("POST /a2a", h.handleRPC)

	// A2A v1.0 HTTP+JSON REST bindings.
	mux.HandleFunc("POST /v1/message:send", h.handleRESTSend)
	mux.HandleFunc("POST /v1/message:stream", h.handleRESTStream)
	mux.HandleFunc("GET /v1/tasks", h.handleRESTListTasks)
	mux.HandleFunc("GET /v1/tasks/{task_id}", h.handleRESTGetTask)
	mux.HandleFunc("POST /v1/tasks/{task_id}", h.handleRESTTaskAction)
	mux.HandleFunc("POST /v1/tasks/{task_id}/pushNotificationConfigs", h.handleRESTCreatePushConfig)
	mux.HandleFunc("GET /v1/tasks/{task_id}/pushNotificationConfigs", h.handleRESTListPushConfigs)
	mux.HandleFunc("GET /v1/tasks/{task_id}/pushNotificationConfigs/{config_id}", h.handleRESTGetPushConfig)
	mux.HandleFunc("DELETE /v1/tasks/{task_id}/pushNotificationConfigs/{config_id}", h.handleRESTDeletePushConfig)
}

// PauseForPermission pauses the active A2A task associated with req.SessionID in TASK_STATE_INPUT_REQUIRED.
func (h *Handler) PauseForPermission(req opencode.PermissionRequest, reason, source string) bool {
	if h == nil || h.runtime == nil {
		return false
	}
	return h.runtime.PauseForPermission(req, reason, source)
}

// Close shuts down the shared OpenCode SSE hub, cancels active task runners, and drains webhook workers.
func (h *Handler) Close() {
	if h == nil {
		return
	}
	if h.runtime != nil {
		h.runtime.Close()
	}
	if h.push != nil {
		h.push.Close()
	}
}

func (h *Handler) now() time.Time {
	if h != nil && h.clock != nil {
		return h.clock()
	}
	return time.Now()
}

func (h *Handler) canAccessTask(ident *auth.Identity, taskID string) bool {
	if ident == nil {
		return false
	}
	return ident.CanAccessOwner(h.state.GetTaskOwner(taskID))
}

// ---------------------------------------------------------------------------
// Wire Request/Response Structs & Error Helpers
// ---------------------------------------------------------------------------

type sendConfig struct {
	AcceptedOutputModes        []string                    `json:"acceptedOutputModes,omitempty"`
	ReturnImmediately          bool                        `json:"returnImmediately,omitempty"`
	HistoryLength              *int                        `json:"historyLength,omitempty"`
	TaskPushNotificationConfig *TaskPushNotificationConfig `json:"taskPushNotificationConfig,omitempty"`
	PushNotificationConfig     *TaskPushNotificationConfig `json:"pushNotificationConfig,omitempty"`
}

func (c *sendConfig) inlinePushConfig() *TaskPushNotificationConfig {
	if c == nil {
		return nil
	}
	if c.TaskPushNotificationConfig != nil {
		return c.TaskPushNotificationConfig
	}
	return c.PushNotificationConfig
}

type sendParams struct {
	Tenant        string         `json:"tenant,omitempty"`
	Message       Message        `json:"message"`
	Configuration *sendConfig    `json:"configuration,omitempty"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

type taskIDParams struct {
	Tenant        string `json:"tenant,omitempty"`
	ID            string `json:"id"`
	HistoryLength *int   `json:"historyLength,omitempty"`
}

type listTasksParams struct {
	Tenant               string `json:"tenant,omitempty"`
	ContextID            string `json:"contextId,omitempty"`
	Status               string `json:"status,omitempty"`
	PageSize             int    `json:"pageSize,omitempty"`
	PageToken            string `json:"pageToken,omitempty"`
	HistoryLength        *int   `json:"historyLength,omitempty"`
	StatusTimestampAfter string `json:"statusTimestampAfter,omitempty"`
	IncludeArtifacts     bool   `json:"includeArtifacts,omitempty"`
}

type listTasksResponse struct {
	Tasks         []*Task `json:"tasks"`
	TotalSize     int     `json:"totalSize"`
	PageSize      int     `json:"pageSize"`
	NextPageToken string  `json:"nextPageToken,omitempty"`
}

type pushConfigParams struct {
	Tenant                 string                      `json:"tenant,omitempty"`
	TaskID                 string                      `json:"taskId,omitempty"`
	ID                     string                      `json:"id,omitempty"`
	PushNotificationConfig *TaskPushNotificationConfig `json:"pushNotificationConfig,omitempty"`
	ConfigID               string                      `json:"pushNotificationConfigId,omitempty"`
	URL                    string                      `json:"url,omitempty"`
	Token                  string                      `json:"token,omitempty"`
	Authentication         *PushAuthInfo               `json:"authentication,omitempty"`
	PageSize               int                         `json:"pageSize,omitempty"`
	PageToken              string                      `json:"pageToken,omitempty"`
}

type listPushConfigsResponse struct {
	Configs       []*TaskPushNotificationConfig `json:"configs"`
	NextPageToken string                        `json:"nextPageToken,omitempty"`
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

type requestError struct {
	httpStatus int
	rpcCode    int
	grpcStatus string
	reason     string
	message    string
}

func (e *requestError) Error() string { return e.message }

func writeErrorRPC(w http.ResponseWriter, id any, err error) {
	var reqErr *requestError
	if errors.As(err, &reqErr) {
		writeRPCErrorWithReason(w, id, reqErr.rpcCode, reqErr.reason, reqErr.message)
		return
	}
	writeRPCError(w, id, -32000, err.Error())
}

func writeErrorREST(w http.ResponseWriter, err error) {
	var reqErr *requestError
	if errors.As(err, &reqErr) {
		writeRESTErrorWithReason(w, reqErr.httpStatus, reqErr.grpcStatus, reqErr.reason, reqErr.message)
		return
	}
	writeRESTError(w, http.StatusBadGateway, "INTERNAL", err.Error())
}

func isSupportedVersion(ver string) bool {
	return ver == "1.0" || strings.HasPrefix(ver, "1.0.") || ver == "0.3" || strings.HasPrefix(ver, "0.3.")
}

func checkRESTVersion(w http.ResponseWriter, r *http.Request) bool {
	if ver := strings.TrimSpace(r.Header.Get("A2A-Version")); ver != "" && !isSupportedVersion(ver) {
		writeRESTErrorWithReason(w, http.StatusBadRequest, "FAILED_PRECONDITION", "VERSION_NOT_SUPPORTED", "unsupported A2A protocol version: "+ver)
		return false
	}
	return true
}

func errorDetails(reason string) []map[string]any {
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
		Error:   &jsonRPCError{Code: code, Message: msg, Data: errorDetails(reason)},
	})
}

func writeRESTError(w http.ResponseWriter, httpStatus int, grpcStatus, msg string) {
	writeRESTErrorWithReason(w, httpStatus, grpcStatus, "", msg)
}

func writeRESTErrorWithReason(w http.ResponseWriter, httpStatus int, grpcStatus, reason, msg string) {
	errObj := map[string]any{
		"code":    httpStatus,
		"status":  grpcStatus,
		"message": msg,
	}
	if details := errorDetails(reason); len(details) > 0 {
		errObj["details"] = details
	}
	writeJSON(w, httpStatus, map[string]any{"error": errObj})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 Endpoint (`POST /a2a`)
// ---------------------------------------------------------------------------

func (h *Handler) handleRPC(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent shim not configured"})
		return
	}
	if !snap.Config.A2AEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "A2A protocol is disabled for this agent"})
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if ver := strings.TrimSpace(r.Header.Get("A2A-Version")); ver != "" && !isSupportedVersion(ver) {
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

	cfg := snap.Config
	switch req.Method {
	case "SendMessage":
		var params sendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		task, err := h.dispatchSend(r.Context(), ident, cfg, params)
		if err != nil {
			writeErrorRPC(w, req.ID, err)
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: StreamEvent{Task: task}})

	case "message/send":
		var params sendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		task, err := h.dispatchSend(r.Context(), ident, cfg, params)
		if err != nil {
			writeErrorRPC(w, req.ID, err)
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: toLegacyTask(task)})

	case "SendStreamingMessage":
		var params sendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		h.executeStream(w, r, ident, cfg, params, true, false, req.ID)

	case "message/stream":
		var params sendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		h.executeStream(w, r, ident, cfg, params, true, true, req.ID)

	case "GetTask":
		var params taskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		taskID := strings.TrimSpace(params.ID)
		if !h.canAccessTask(ident, taskID) {
			writeRPCErrorWithReason(w, req.ID, -32001, "TASK_NOT_FOUND", "Task not found")
			return
		}
		task, ok := h.state.GetTask(taskID)
		if !ok {
			writeRPCErrorWithReason(w, req.ID, -32001, "TASK_NOT_FOUND", "Task not found")
			return
		}
		normalizeTaskV1InPlace(task)
		applyHistoryLength(task, params.HistoryLength)
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: task})

	case "tasks/get":
		var params taskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		taskID := strings.TrimSpace(params.ID)
		if !h.canAccessTask(ident, taskID) {
			writeRPCErrorWithReason(w, req.ID, -32001, "TASK_NOT_FOUND", "Task not found")
			return
		}
		task, ok := h.state.GetTask(taskID)
		if !ok {
			writeRPCErrorWithReason(w, req.ID, -32001, "TASK_NOT_FOUND", "Task not found")
			return
		}
		applyHistoryLength(task, params.HistoryLength)
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: toLegacyTask(task)})

	case "ListTasks":
		var params listTasksParams
		if len(req.Params) > 0 && string(req.Params) != "null" {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: "+err.Error())
				return
			}
		}
		resp, err := h.listTasks(ident, params)
		if err != nil {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: resp})

	case "CancelTask":
		var params taskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		task, err := h.cancelTask(r.Context(), ident, strings.TrimSpace(params.ID))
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
		var params taskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		task, err := h.cancelTask(r.Context(), ident, strings.TrimSpace(params.ID))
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
		var params taskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: task id is required")
			return
		}
		h.executeSubscribeTask(w, r, ident, strings.TrimSpace(params.ID), true, req.ID)

	case "CreateTaskPushNotificationConfig", "tasks/pushNotificationConfig/set":
		var params pushConfigParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: "+err.Error())
			return
		}
		saved, err := h.createPushConfig(ident, params.TaskID, params)
		if err != nil {
			writeErrorRPC(w, req.ID, err)
			return
		}
		var result any = saved
		if req.Method == "tasks/pushNotificationConfig/set" {
			result = map[string]any{"taskId": saved.TaskID, "pushNotificationConfig": saved}
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: result})

	case "GetTaskPushNotificationConfig", "tasks/pushNotificationConfig/get":
		var params pushConfigParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: "+err.Error())
			return
		}
		taskID, configID := resolvePushConfigLookup(params)
		pushCfg, err := h.getPushConfig(ident, taskID, configID, req.Method == "tasks/pushNotificationConfig/get")
		if err != nil {
			writeErrorRPC(w, req.ID, err)
			return
		}
		var result any = pushCfg
		if req.Method == "tasks/pushNotificationConfig/get" {
			result = map[string]any{"taskId": pushCfg.TaskID, "pushNotificationConfig": pushCfg}
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: result})

	case "ListTaskPushNotificationConfigs", "tasks/pushNotificationConfig/list":
		var params pushConfigParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: "+err.Error())
			return
		}
		taskID := strings.TrimSpace(params.TaskID)
		if taskID == "" {
			taskID = strings.TrimSpace(params.ID)
		}
		resp, err := h.listPushConfigs(ident, taskID, params.PageSize, params.PageToken)
		if err != nil {
			writeErrorRPC(w, req.ID, err)
			return
		}
		var result any = resp
		if req.Method == "tasks/pushNotificationConfig/list" {
			legacy := make([]map[string]any, 0, len(resp.Configs))
			for _, c := range resp.Configs {
				legacy = append(legacy, map[string]any{"taskId": c.TaskID, "pushNotificationConfig": c})
			}
			result = legacy
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: result})

	case "DeleteTaskPushNotificationConfig", "tasks/pushNotificationConfig/delete":
		var params pushConfigParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCErrorWithReason(w, req.ID, -32602, "INVALID_PARAMS", "Invalid params: "+err.Error())
			return
		}
		taskID, configID := resolvePushConfigLookup(params)
		if err := h.deletePushConfig(ident, taskID, configID); err != nil {
			writeErrorRPC(w, req.ID, err)
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})

	case "GetExtendedAgentCard", "agent/getAuthenticatedExtendedCard":
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: buildAgentCard(cfg, r, true)})

	default:
		writeRPCErrorWithReason(w, req.ID, -32601, "METHOD_NOT_FOUND", "Method not found: "+req.Method)
	}
}

// ---------------------------------------------------------------------------
// HTTP/REST A2A v1.0 Bindings (`/v1/*`)
// ---------------------------------------------------------------------------

func (h *Handler) handleRESTSend(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	var params sendParams
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&params); err != nil {
		writeRESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid request body: "+err.Error())
		return
	}
	task, err := h.dispatchSend(r.Context(), ident, snap.Config, params)
	if err != nil {
		writeErrorREST(w, err)
		return
	}
	writeJSON(w, http.StatusOK, StreamEvent{Task: task})
}

func (h *Handler) handleRESTStream(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	var params sendParams
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&params); err != nil {
		writeRESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid request body: "+err.Error())
		return
	}
	h.executeStream(w, r, ident, snap.Config, params, false, false, nil)
}

func (h *Handler) handleRESTListTasks(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	q := r.URL.Query()
	params := listTasksParams{
		ContextID:            strings.TrimSpace(q.Get("contextId")),
		Status:               strings.TrimSpace(q.Get("status")),
		PageToken:            strings.TrimSpace(q.Get("pageToken")),
		StatusTimestampAfter: strings.TrimSpace(q.Get("statusTimestampAfter")),
		IncludeArtifacts:     strings.EqualFold(strings.TrimSpace(q.Get("includeArtifacts")), "true"),
	}
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			writeRESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid pageSize")
			return
		}
		params.PageSize = n
	}
	if raw := strings.TrimSpace(q.Get("historyLength")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeRESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid historyLength")
			return
		}
		params.HistoryLength = &n
	}
	resp, err := h.listTasks(ident, params)
	if err != nil {
		writeRESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleRESTGetTask(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	taskID := strings.TrimSpace(r.PathValue("task_id"))
	if !h.canAccessTask(ident, taskID) {
		writeRESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "TASK_NOT_FOUND", "task not found")
		return
	}
	task, ok := h.state.GetTask(taskID)
	if !ok {
		writeRESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "TASK_NOT_FOUND", "task not found")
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

func (h *Handler) handleRESTTaskAction(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	raw := strings.TrimSpace(r.PathValue("task_id"))
	lastColon := strings.LastIndex(raw, ":")
	if lastColon <= 0 || lastColon == len(raw)-1 {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "unsupported task action")
		return
	}
	taskID := strings.TrimSpace(raw[:lastColon])
	action := strings.TrimSpace(raw[lastColon+1:])
	if taskID == "" || action == "" {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "unsupported task action")
		return
	}
	switch action {
	case "cancel":
		task, err := h.cancelTask(r.Context(), ident, taskID)
		if err != nil {
			if errors.Is(err, errTaskNotCancelable) {
				writeRESTErrorWithReason(w, http.StatusBadRequest, "FAILED_PRECONDITION", "TASK_NOT_CANCELABLE", err.Error())
				return
			}
			writeRESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "TASK_NOT_FOUND", err.Error())
			return
		}
		normalizeTaskV1InPlace(task)
		writeJSON(w, http.StatusOK, task)
	case "subscribe":
		h.executeSubscribeTask(w, r, ident, taskID, false, nil)
	default:
		writeRESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "METHOD_NOT_FOUND", "unsupported task action")
	}
}

func (h *Handler) handleRESTCreatePushConfig(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	var params pushConfigParams
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&params); err != nil {
		writeRESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid request body: "+err.Error())
		return
	}
	saved, err := h.createPushConfig(ident, r.PathValue("task_id"), params)
	if err != nil {
		writeErrorREST(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (h *Handler) handleRESTGetPushConfig(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	cfg, err := h.getPushConfig(ident, r.PathValue("task_id"), r.PathValue("config_id"), false)
	if err != nil {
		writeErrorREST(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (h *Handler) handleRESTListPushConfigs(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	q := r.URL.Query()
	pageSize := 0
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			writeRESTError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid pageSize")
			return
		}
		pageSize = n
	}
	resp, err := h.listPushConfigs(ident, r.PathValue("task_id"), pageSize, q.Get("pageToken"))
	if err != nil {
		writeErrorREST(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleRESTDeletePushConfig(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	ident, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke)
	if status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	if err := h.deletePushConfig(ident, r.PathValue("task_id"), r.PathValue("config_id")); err != nil {
		writeErrorREST(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// ---------------------------------------------------------------------------
// Push Notification Config Operations
// ---------------------------------------------------------------------------

func resolvePushConfigLookup(params pushConfigParams) (taskID, configID string) {
	taskID = strings.TrimSpace(params.TaskID)
	configID = strings.TrimSpace(params.ID)
	if taskID == "" && configID != "" {
		taskID = configID
		configID = strings.TrimSpace(params.ConfigID)
	} else if configID == "" {
		configID = strings.TrimSpace(params.ConfigID)
	}
	return taskID, configID
}

func (h *Handler) createPushConfig(ident *auth.Identity, taskID string, params pushConfigParams) (*TaskPushNotificationConfig, error) {
	resolvedTaskID := strings.TrimSpace(taskID)
	if resolvedTaskID == "" {
		resolvedTaskID = strings.TrimSpace(params.TaskID)
	}
	if resolvedTaskID == "" {
		return nil, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: "taskId is required"}
	}
	if !h.canAccessTask(ident, resolvedTaskID) {
		return nil, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
	}
	cfg := &TaskPushNotificationConfig{
		ID:             strings.TrimSpace(params.ID),
		TaskID:         resolvedTaskID,
		URL:            strings.TrimSpace(params.URL),
		Token:          strings.TrimSpace(params.Token),
		Authentication: params.Authentication,
	}
	if params.PushNotificationConfig != nil {
		if cfg.ID == "" {
			cfg.ID = strings.TrimSpace(params.PushNotificationConfig.ID)
		}
		if cfg.URL == "" {
			cfg.URL = strings.TrimSpace(params.PushNotificationConfig.URL)
		}
		if cfg.Token == "" {
			cfg.Token = strings.TrimSpace(params.PushNotificationConfig.Token)
		}
		if cfg.Authentication == nil {
			cfg.Authentication = params.PushNotificationConfig.Authentication
		}
	}
	if err := ValidatePushConfig(cfg, h.push.AllowInsecureLocal()); err != nil {
		return nil, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: err.Error()}
	}
	saved, err := h.state.PutPushConfig(cfg)
	if err != nil {
		if errors.Is(err, errTaskNotFound) {
			return nil, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
		}
		return nil, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: err.Error()}
	}
	return saved, nil
}

func (h *Handler) getPushConfig(ident *auth.Identity, taskID, configID string, allowFirstLegacy bool) (*TaskPushNotificationConfig, error) {
	taskID = strings.TrimSpace(taskID)
	configID = strings.TrimSpace(configID)
	if taskID == "" {
		return nil, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: "taskId is required"}
	}
	if !h.canAccessTask(ident, taskID) {
		return nil, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
	}
	if configID == "" && allowFirstLegacy {
		list, _, taskExists := h.state.ListPushConfigs(taskID, 1, 0)
		if !taskExists {
			return nil, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
		}
		if len(list) == 0 {
			return nil, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "NOT_FOUND", message: "push notification config not found"}
		}
		return list[0], nil
	}
	if configID == "" {
		return nil, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: "push notification config id is required"}
	}
	cfg, taskExists, cfgExists := h.state.GetPushConfig(taskID, configID)
	if !taskExists {
		return nil, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
	}
	if !cfgExists {
		return nil, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "NOT_FOUND", message: "push notification config not found"}
	}
	return cfg, nil
}

func (h *Handler) listPushConfigs(ident *auth.Identity, taskID string, pageSize int, pageToken string) (*listPushConfigsResponse, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: "taskId is required"}
	}
	if !h.canAccessTask(ident, taskID) {
		return nil, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
	}
	offset := 0
	if strings.TrimSpace(pageToken) != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(pageToken))
		if err != nil || parsed < 0 {
			return nil, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: "invalid pageToken"}
		}
		offset = parsed
	}
	configs, total, taskExists := h.state.ListPushConfigs(taskID, pageSize, offset)
	if !taskExists {
		return nil, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
	}
	nextToken := ""
	if offset+len(configs) < total {
		nextToken = strconv.Itoa(offset + len(configs))
	}
	return &listPushConfigsResponse{Configs: configs, NextPageToken: nextToken}, nil
}

func (h *Handler) deletePushConfig(ident *auth.Identity, taskID, configID string) error {
	taskID = strings.TrimSpace(taskID)
	configID = strings.TrimSpace(configID)
	if taskID == "" || configID == "" {
		return &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: "taskId and config id are required"}
	}
	if !h.canAccessTask(ident, taskID) {
		return &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
	}
	taskExists, deleted := h.state.DeletePushConfig(taskID, configID)
	if !taskExists {
		return &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
	}
	if !deleted {
		return &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "NOT_FOUND", message: "push notification config not found"}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Task Dispatch, Streaming, Subscription & Cancellation
// ---------------------------------------------------------------------------

func (h *Handler) listTasks(ident *auth.Identity, params listTasksParams) (*listTasksResponse, error) {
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
	ownerFilter := ""
	if ident != nil && !ident.IsAdmin() {
		ownerFilter = ident.OwnerID()
	}

	tasks, total := h.state.ListTasks(ListTasksFilter{
		OwnerID:              ownerFilter,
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
	return &listTasksResponse{
		Tasks:         tasks,
		TotalSize:     total,
		PageSize:      pageSize,
		NextPageToken: nextToken,
	}, nil
}

func (h *Handler) validateInlinePushConfig(cfg *sendConfig) (*TaskPushNotificationConfig, error) {
	inline := cfg.inlinePushConfig()
	if inline == nil {
		return nil, nil
	}
	if err := ValidatePushConfig(inline, h.push.AllowInsecureLocal()); err != nil {
		return nil, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: err.Error()}
	}
	return clonePushConfig(inline), nil
}

func mapResumeError(err error) error {
	var reqErr *requestError
	if errors.As(err, &reqErr) {
		return reqErr
	}
	switch {
	case errors.Is(err, errApprovalRequiresAdmin):
		return &requestError{httpStatus: http.StatusForbidden, rpcCode: -32004, grpcStatus: "PERMISSION_DENIED", reason: "PERMISSION_DENIED", message: err.Error()}
	case errors.Is(err, errInvalidApprovalReply), errors.Is(err, errInvalidFormReply), errors.Is(err, errTaskContextMismatch):
		return &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: err.Error()}
	case errors.Is(err, errTaskAlreadyRunning):
		return &requestError{httpStatus: http.StatusConflict, rpcCode: -32602, grpcStatus: "ALREADY_EXISTS", reason: "INVALID_PARAMS", message: err.Error()}
	case errors.Is(err, errTaskNotResumable):
		return &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "FAILED_PRECONDITION", reason: "INVALID_PARAMS", message: err.Error()}
	default:
		return err
	}
}

func (h *Handler) checkContextNotPaused(ident *auth.Identity, contextID string) error {
	ctxID := strings.TrimSpace(contextID)
	if ctxID == "" {
		return nil
	}
	pausedTaskID, paused := h.runtime.pausedTaskInContext(ctxID)
	if !paused {
		return nil
	}
	msg := fmt.Sprintf("context %q currently has a task waiting for input; resume or cancel it before starting a new task", ctxID)
	if h.canAccessTask(ident, pausedTaskID) {
		msg = fmt.Sprintf("context %q currently has task %q waiting for input (TASK_STATE_INPUT_REQUIRED); resume or cancel it first", ctxID, pausedTaskID)
	}
	return &requestError{httpStatus: http.StatusConflict, rpcCode: -32602, grpcStatus: "FAILED_PRECONDITION", reason: "INVALID_PARAMS", message: msg}
}

func (h *Handler) initTask(ident *auth.Identity, cfg config.ShimConfig, params sendParams, initialState string) (*Task, Message, error) {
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
		initialState = StateSubmitted
	}
	nowTS := formatTimestamp(h.now())
	task := &Task{
		ID:        taskID,
		ContextID: contextID,
		Status: TaskStatus{
			State:     initialState,
			Timestamp: nowTS,
		},
		History: []Message{msg},
		Metadata: map[string]any{
			"agent_id": cfg.AgentID,
		},
	}
	if existing, inserted := h.state.CreateTaskIfAbsent(task, ident.OwnerID()); !inserted {
		conflictMsg := fmt.Sprintf("task id %q already exists", taskID)
		if h.canAccessTask(ident, taskID) && existing != nil {
			conflictMsg = fmt.Sprintf("task id %q already exists (context=%s)", taskID, existing.ContextID)
		}
		return nil, Message{}, &requestError{httpStatus: http.StatusConflict, rpcCode: -32602, grpcStatus: "ALREADY_EXISTS", reason: "INVALID_PARAMS", message: conflictMsg}
	}
	return task, msg, nil
}

func (h *Handler) lookupResumableRunner(ident *auth.Identity, taskID string) (*taskRunner, bool, error) {
	existing, exists := h.state.GetTask(taskID)
	if !exists {
		return nil, false, nil
	}
	if !h.canAccessTask(ident, taskID) {
		return nil, true, &requestError{httpStatus: http.StatusNotFound, rpcCode: -32001, grpcStatus: "NOT_FOUND", reason: "TASK_NOT_FOUND", message: "Task not found"}
	}
	state := normalizeV1TaskState(existing.Status.State)
	if state != StateInputRequired {
		if isTerminalTaskState(state) {
			return nil, true, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "FAILED_PRECONDITION", reason: "INVALID_PARAMS", message: fmt.Sprintf("task id %q is already in terminal state %s", taskID, state)}
		}
		return nil, true, &requestError{httpStatus: http.StatusConflict, rpcCode: -32602, grpcStatus: "ALREADY_EXISTS", reason: "INVALID_PARAMS", message: fmt.Sprintf("task id %q already exists and is %s (context=%s)", taskID, state, existing.ContextID)}
	}
	runner := h.runtime.getRunner(taskID)
	if runner == nil {
		return nil, true, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "FAILED_PRECONDITION", reason: "INVALID_PARAMS", message: fmt.Sprintf("task id %q is no longer active; start a new task in context %q", taskID, existing.ContextID)}
	}
	return runner, true, nil
}

func (h *Handler) dispatchSend(ctx context.Context, ident *auth.Identity, cfg config.ShimConfig, params sendParams) (*Task, error) {
	inlinePush, err := h.validateInlinePushConfig(params.Configuration)
	if err != nil {
		return nil, err
	}

	if reqTaskID := strings.TrimSpace(params.Message.TaskID); reqTaskID != "" {
		runner, exists, lookupErr := h.lookupResumableRunner(ident, reqTaskID)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if exists {
			if _, err := runner.Resume(ctx, ident, params.Message, false, inlinePush); err != nil {
				return nil, mapResumeError(err)
			}
			if params.Configuration != nil && params.Configuration.ReturnImmediately {
				snap, ok := h.state.GetTask(reqTaskID)
				if !ok {
					return nil, errTaskNotFound
				}
				normalizeTaskV1InPlace(snap)
				applyHistoryLength(snap, params.Configuration.HistoryLength)
				return snap, nil
			}
			result, waitErr := runner.WaitUntilYieldOrDone(ctx)
			if waitErr != nil {
				if !runner.detached && !runner.isPausedOrFinished() {
					runner.Cancel(context.Background(), "request canceled by caller")
				}
				return nil, waitErr
			}
			if params.Configuration != nil {
				applyHistoryLength(result, params.Configuration.HistoryLength)
			}
			return result, nil
		}
	}

	if err := h.checkContextNotPaused(ident, params.Message.ContextID); err != nil {
		return nil, err
	}
	if !hasInboundPromptContent(params.Message) {
		return nil, &requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: "message contains no text, data, or file parts"}
	}

	returnImmediately := params.Configuration != nil && params.Configuration.ReturnImmediately
	task, msg, err := h.initTask(ident, cfg, params, StateSubmitted)
	if err != nil {
		return nil, err
	}
	if err := h.runtime.attachInlinePushConfig(task.ID, inlinePush); err != nil {
		return nil, err
	}

	runner := h.runtime.createRunner(cfg, task, msg, ident.OwnerID(), returnImmediately)
	if returnImmediately {
		snapshot := cloneTask(task)
		normalizeTaskV1InPlace(snapshot)
		if params.Configuration != nil {
			applyHistoryLength(snapshot, params.Configuration.HistoryLength)
		}
		runner.Start()
		return snapshot, nil
	}

	runner.Start()
	result, waitErr := runner.WaitUntilYieldOrDone(ctx)
	if waitErr != nil {
		if !runner.isPausedOrFinished() {
			runner.Cancel(context.Background(), "request canceled by caller")
		}
		return nil, waitErr
	}
	if params.Configuration != nil {
		applyHistoryLength(result, params.Configuration.HistoryLength)
	}
	return result, nil
}

func (h *Handler) writeSSEEvent(w http.ResponseWriter, flusher http.Flusher, ev StreamEvent, wrapJSONRPC, legacyV0 bool, rpcID any) {
	if legacyV0 && ev.StatusUpdate != nil {
		v1State := normalizeV1TaskState(ev.StatusUpdate.Status.State)
		stCopy := cloneTaskStatus(ev.StatusUpdate.Status)
		stCopy.State = toLegacyTaskState(v1State)
		if stCopy.Message != nil {
			stCopy.Message.Role = toLegacyRole(stCopy.Message.Role)
		}
		su := *ev.StatusUpdate
		su.Status = stCopy
		su.Final = boolPtr(isTerminalTaskState(v1State) || v1State == StateInputRequired)
		ev.StatusUpdate = &su
	}
	var payload any = ev
	if wrapJSONRPC {
		payload = jsonRPCResponse{JSONRPC: "2.0", ID: rpcID, Result: ev}
	}
	raw, mErr := json.Marshal(payload)
	if mErr != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
	flusher.Flush()
}

func (h *Handler) executeStream(
	w http.ResponseWriter,
	r *http.Request,
	ident *auth.Identity,
	cfg config.ShimConfig,
	params sendParams,
	wrapJSONRPC bool,
	legacyV0 bool,
	rpcID any,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeRESTError(w, http.StatusInternalServerError, "INTERNAL", "streaming unsupported")
		return
	}

	writePreStreamErr := func(err error) {
		if wrapJSONRPC {
			writeErrorRPC(w, rpcID, err)
		} else {
			writeErrorREST(w, err)
		}
	}

	inlinePush, err := h.validateInlinePushConfig(params.Configuration)
	if err != nil {
		writePreStreamErr(err)
		return
	}

	var runner *taskRunner
	var sub *taskSubscription
	resumed := false

	if reqTaskID := strings.TrimSpace(params.Message.TaskID); reqTaskID != "" {
		existingRunner, exists, lookupErr := h.lookupResumableRunner(ident, reqTaskID)
		if lookupErr != nil {
			writePreStreamErr(lookupErr)
			return
		}
		if exists {
			sub, err = existingRunner.Resume(r.Context(), ident, params.Message, true, inlinePush)
			if err != nil {
				writePreStreamErr(mapResumeError(err))
				return
			}
			runner = existingRunner
			resumed = true
		}
	}

	if !resumed {
		if err := h.checkContextNotPaused(ident, params.Message.ContextID); err != nil {
			writePreStreamErr(err)
			return
		}
		if !hasInboundPromptContent(params.Message) {
			writePreStreamErr(&requestError{httpStatus: http.StatusBadRequest, rpcCode: -32602, grpcStatus: "INVALID_ARGUMENT", reason: "INVALID_PARAMS", message: "message contains no text, data, or file parts"})
			return
		}
		task, msg, initErr := h.initTask(ident, cfg, params, StateSubmitted)
		if initErr != nil {
			writePreStreamErr(initErr)
			return
		}
		if err := h.runtime.attachInlinePushConfig(task.ID, inlinePush); err != nil {
			writePreStreamErr(err)
			return
		}
		runner = h.runtime.createRunner(cfg, task, msg, ident.OwnerID(), false)
		sub = runner.Subscribe(true)
		runner.Start()
	}
	defer sub.unsub()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if !legacyV0 {
		initial := cloneTask(sub.initialTask)
		if params.Configuration != nil {
			applyHistoryLength(initial, params.Configuration.HistoryLength)
		}
		h.writeSSEEvent(w, flusher, StreamEvent{Task: initial}, wrapJSONRPC, false, rpcID)
	} else if resumed {
		h.writeSSEEvent(w, flusher, StreamEvent{
			StatusUpdate: &StatusUpdateEvent{
				TaskID:    sub.initialTask.ID,
				ContextID: sub.initialTask.ContextID,
				Status:    sub.initialTask.Status,
			},
		}, wrapJSONRPC, true, rpcID)
	}

	for {
		select {
		case <-r.Context().Done():
			if !runner.detached && !runner.isPausedOrFinished() {
				runner.Cancel(context.Background(), "client disconnected")
			}
			return
		case ev, open := <-sub.ch:
			if !open {
				return
			}
			h.writeSSEEvent(w, flusher, ev, wrapJSONRPC, legacyV0, rpcID)
		}
	}
}

func (h *Handler) executeSubscribeTask(
	w http.ResponseWriter,
	r *http.Request,
	ident *auth.Identity,
	taskID string,
	wrapJSONRPC bool,
	rpcID any,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeRESTError(w, http.StatusInternalServerError, "INTERNAL", "streaming unsupported")
		return
	}

	if !h.canAccessTask(ident, taskID) {
		if wrapJSONRPC {
			writeRPCErrorWithReason(w, rpcID, -32001, "TASK_NOT_FOUND", "Task not found")
		} else {
			writeRESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "TASK_NOT_FOUND", "task not found")
		}
		return
	}

	runner := h.runtime.getRunner(taskID)
	var sub *taskSubscription
	var initialTask *Task

	if runner != nil {
		sub = runner.Subscribe(true)
		defer sub.unsub()
		initialTask = sub.initialTask
	} else {
		task, exists := h.state.GetTask(taskID)
		if !exists {
			if wrapJSONRPC {
				writeRPCErrorWithReason(w, rpcID, -32001, "TASK_NOT_FOUND", "Task not found")
			} else {
				writeRESTErrorWithReason(w, http.StatusNotFound, "NOT_FOUND", "TASK_NOT_FOUND", "task not found")
			}
			return
		}
		normalizeTaskV1InPlace(task)
		initialTask = task
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	h.writeSSEEvent(w, flusher, StreamEvent{Task: initialTask}, wrapJSONRPC, false, rpcID)
	if isTerminalTaskState(initialTask.Status.State) || initialTask.Status.State == StateInputRequired || sub == nil {
		return
	}

	if sub.catchupText != "" {
		h.writeSSEEvent(w, flusher, StreamEvent{
			ArtifactUpdate: &ArtifactUpdateEvent{
				TaskID:    initialTask.ID,
				ContextID: initialTask.ContextID,
				Artifact: Artifact{
					ArtifactID: sub.artifactID,
					Name:       "response",
					Parts:      []Part{NewTextPart(sub.catchupText)},
				},
				Append:    false,
				LastChunk: false,
			},
		}, wrapJSONRPC, false, rpcID)
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-sub.ch:
			if !open {
				return
			}
			h.writeSSEEvent(w, flusher, ev, wrapJSONRPC, false, rpcID)
		}
	}
}

func (h *Handler) cancelTask(ctx context.Context, ident *auth.Identity, taskID string) (*Task, error) {
	if !h.canAccessTask(ident, taskID) {
		return nil, errTaskNotFound
	}
	if runner := h.runtime.getRunner(taskID); runner != nil {
		snap, transitioned := runner.Cancel(ctx, "Task canceled by caller")
		if !transitioned {
			return nil, errTaskNotCancelable
		}
		return snap, nil
	}

	nowTS := formatTimestamp(h.now())
	task, transitioned, exists := h.state.CancelTask(taskID, nowTS)
	if !exists {
		return nil, errTaskNotFound
	}
	if !transitioned {
		return nil, errTaskNotCancelable
	}
	if sessID, ok := task.Metadata["session_id"].(string); ok && sessID != "" {
		_, _ = h.opencode.InterruptSession(ctx, sessID)
	}
	h.runtime.notifyPush(task)
	return task, nil
}
