package agentshim

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/LeaflowNET/run-agent/internal/agentspec"
	"github.com/LeaflowNET/run-agent/internal/agenttoken"
)

// ---------------------------------------------------------------------------
// A2A v1.0 Protocol Models
// ---------------------------------------------------------------------------

type A2APart struct {
	Type      string         `json:"type,omitempty"` // Optional compatibility tag ("text"|"file"|"data")
	Text      string         `json:"text,omitempty"`
	Raw       string         `json:"raw,omitempty"`       // A2A v1.0 base64 bytes
	URL       string         `json:"url,omitempty"`       // A2A v1.0 remote URI
	MediaType string         `json:"mediaType,omitempty"` // A2A v1.0 mediaType
	Filename  string         `json:"filename,omitempty"`  // A2A v1.0 filename
	Data      map[string]any `json:"data,omitempty"`      // A2A v1.0 structured JSON part
	File      *A2ALegacyFile `json:"file,omitempty"`      // Legacy A2A file wrapper compatibility
}

type A2ALegacyFile struct {
	Name     string `json:"name,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Bytes    string `json:"bytes,omitempty"`
	URI      string `json:"uri,omitempty"`
}

type A2AMessage struct {
	MessageID string         `json:"messageId"`
	Role      string         `json:"role"` // "user" | "agent"
	Parts     []A2APart      `json:"parts"`
	ContextID string         `json:"contextId,omitempty"`
	TaskID    string         `json:"taskId,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type A2ATaskStatus struct {
	State     string      `json:"state"` // "submitted"|"working"|"input-required"|"completed"|"failed"|"canceled"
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
	Final     bool          `json:"final"`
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
}

type a2aSendParams struct {
	Message       A2AMessage     `json:"message"`
	Configuration map[string]any `json:"configuration,omitempty"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

type a2aTaskIDParams struct {
	ID            string `json:"id"`
	HistoryLength int    `json:"historyLength,omitempty"`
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

// ---------------------------------------------------------------------------
// AgentCard Discovery Handlers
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
			writeAuthError(w, status, msg)
			return
		}
	}
	extended := !strings.EqualFold(st.cfg.CardVisibility, "public")
	writeJSON(w, http.StatusOK, buildAgentCard(st.cfg, r, extended))
}

func (s *Server) handleExtendedAgentCard(w http.ResponseWriter, r *http.Request) {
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
		writeAuthError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, buildAgentCard(st.cfg, r, true))
}

func buildAgentCard(cfg agentspec.ShimConfig, r *http.Request, extended bool) map[string]any {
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

	skills := make([]map[string]any, 0, len(cfg.A2ASkills))
	if extended {
		for _, sk := range cfg.A2ASkills {
			entry := map[string]any{
				"id":          sk.ID,
				"name":        sk.Name,
				"description": sk.Description,
			}
			if len(sk.Tags) > 0 {
				entry["tags"] = sk.Tags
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
	if !extended && desc == "" {
		desc = "Leaflow Managed Agent"
	}

	card := map[string]any{
		"name":            cfg.Name,
		"description":     desc,
		"url":             baseURL + "/a2a",
		"version":         fmt.Sprintf("1.0.%d", cfg.ConfigGeneration),
		"protocolVersion": "1.0",
		"provider": map[string]string{
			"organization": "Leaflow",
			"url":          "https://leaflow.cloud",
		},
		"capabilities": map[string]bool{
			"streaming":              true,
			"pushNotifications":      false,
			"stateTransitionHistory": true,
		},
		"defaultInputModes":  []string{"text/plain", "application/json"},
		"defaultOutputModes": []string{"text/plain", "application/json"},
		"skills":             skills,
		"securitySchemes": map[string]any{
			"bearerAuth": map[string]string{
				"type":         "http",
				"scheme":       "bearer",
				"bearerFormat": "Leaflow Agent API Key (lfag_*) or Ed25519 Session Token",
			},
		},
		"security": []map[string][]string{
			{"bearerAuth": {}},
		},
		"supportsAuthenticatedExtendedCard": true,
		"additionalInterfaces": []map[string]string{
			{"url": baseURL + "/a2a", "transport": "JSONRPC"},
			{"url": baseURL + "/v1", "transport": "HTTP+JSON"},
		},
	}
	if extended {
		card["metadata"] = map[string]any{
			"agent_id":           cfg.AgentID,
			"slug":               cfg.Slug,
			"harness_type":       cfg.HarnessType,
			"a2a_workspace_mode": effectiveA2AWorkspaceMode(cfg),
			"harness_url":        baseURL + "/harness",
		}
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
		writeAuthError(w, status, msg)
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
	case "message/send", "SendMessage":
		var params a2aSendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		task, err := s.executeA2ASend(r.Context(), st.cfg, params)
		if err != nil {
			writeRPCError(w, req.ID, -32000, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: task})

	case "message/stream", "SendStreamingMessage":
		var params a2aSendParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, req.ID, -32602, "Invalid params: "+err.Error())
			return
		}
		s.executeA2AStream(w, r, st.cfg, params, true, req.ID)

	case "tasks/get", "GetTask":
		var params a2aTaskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCError(w, req.ID, -32602, "Invalid params: task id is required")
			return
		}
		task, ok := s.state.GetTask(strings.TrimSpace(params.ID))
		if !ok {
			writeRPCError(w, req.ID, -32001, "Task not found")
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: task})

	case "tasks/cancel", "CancelTask":
		var params a2aTaskIDParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
			writeRPCError(w, req.ID, -32602, "Invalid params: task id is required")
			return
		}
		task, err := s.cancelA2ATask(r.Context(), strings.TrimSpace(params.ID))
		if err != nil {
			writeRPCError(w, req.ID, -32001, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: task})

	default:
		writeRPCError(w, req.ID, -32601, "Method not found: "+req.Method)
	}
}

func writeRPCError(w http.ResponseWriter, id any, code int, msg string) {
	writeJSON(w, http.StatusOK, jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: code, Message: msg},
	})
}

// ---------------------------------------------------------------------------
// HTTP/REST A2A v1.0 Bindings (`/v1/message:send`, `/v1/message:stream`, `/v1/tasks/...`)
// ---------------------------------------------------------------------------

func (s *Server) handleA2ARESTSend(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "A2A protocol is disabled for this agent"})
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		writeAuthError(w, status, msg)
		return
	}
	var params a2aSendParams
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&params); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	task, err := s.executeA2ASend(r.Context(), st.cfg, params)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) handleA2ARESTStream(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "A2A protocol is disabled for this agent"})
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		writeAuthError(w, status, msg)
		return
	}
	var params a2aSendParams
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&params); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	s.executeA2AStream(w, r, st.cfg, params, false, nil)
}

func (s *Server) handleA2ARESTGetTask(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "A2A protocol is disabled for this agent"})
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		writeAuthError(w, status, msg)
		return
	}
	taskID := strings.TrimSpace(r.PathValue("task_id"))
	task, ok := s.state.GetTask(taskID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) handleA2ARESTTaskAction(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil || !st.cfg.A2AEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "A2A protocol is disabled for this agent"})
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeA2AInvoke); status != 0 {
		writeAuthError(w, status, msg)
		return
	}
	raw := strings.TrimSpace(r.PathValue("task_id"))
	taskID, action, hasAction := strings.Cut(raw, ":")
	if !hasAction || action != "cancel" || strings.TrimSpace(taskID) == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unsupported task action"})
		return
	}
	task, err := s.cancelA2ATask(r.Context(), strings.TrimSpace(taskID))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, task)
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
		if strings.TrimSpace(p.Text) != "" {
			textParts = append(textParts, p.Text)
		}
		if len(p.Data) > 0 {
			if rawJSON, err := json.MarshalIndent(p.Data, "", "  "); err == nil {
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

func (s *Server) initTask(cfg agentspec.ShimConfig, params a2aSendParams) (*A2ATask, A2AMessage, error) {
	msg := params.Message
	if strings.TrimSpace(msg.MessageID) == "" {
		msg.MessageID = "msg_" + uuid.Must(uuid.NewV7()).String()
	}
	if strings.TrimSpace(msg.Role) == "" {
		msg.Role = "user"
	}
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

	nowTS := s.now().UTC().Format(time.RFC3339Nano)
	task := &A2ATask{
		ID:        taskID,
		ContextID: contextID,
		Status: A2ATaskStatus{
			State:     "working",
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

func (s *Server) executeA2ASend(ctx context.Context, cfg agentspec.ShimConfig, params a2aSendParams) (*A2ATask, error) {
	task, msg, err := s.initTask(cfg, params)
	if err != nil {
		return nil, err
	}
	unlock, lockErr := s.lockContext(ctx, task.ContextID)
	if lockErr != nil {
		s.finalizeTask(task, "canceled", "", "request canceled while waiting for context lock")
		return nil, lockErr
	}
	defer unlock()

	binding, err := s.ensureContextSession(ctx, cfg, task.ContextID)
	if err != nil {
		s.finalizeTask(task, "failed", "", err.Error())
		return nil, err
	}
	task.Metadata["session_id"] = binding.SessionID
	task.Metadata["workspace_dir"] = binding.Directory

	promptText, files, err := prepareInboundPrompt(cfg, binding.Directory, msg)
	if err != nil {
		s.finalizeTask(task, "failed", "", err.Error())
		return nil, err
	}
	s.state.PutTask(task)

	if err := s.opencode.SendPrompt(ctx, binding.SessionID, promptText, files); err != nil {
		s.finalizeTask(task, "failed", "", err.Error())
		return task, nil
	}
	if err := s.opencode.WaitSession(ctx, binding.SessionID); err != nil {
		if ctx.Err() != nil {
			intCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = s.opencode.InterruptSession(intCtx, binding.SessionID)
			cancel()
			s.finalizeTask(task, "canceled", "", "request canceled by caller")
			return task, nil
		}
		s.finalizeTask(task, "failed", "", err.Error())
		return task, nil
	}

	msgs, err := s.opencode.ListMessages(ctx, binding.SessionID, 25)
	if err != nil {
		s.finalizeTask(task, "failed", "", err.Error())
		return task, nil
	}
	replyText, errMsg, outcome := extractLatestTurnReply(msgs)
	state := "completed"
	switch outcome {
	case "failed":
		state = "failed"
	case "interrupted":
		state = "canceled"
	default:
		if errMsg != "" && replyText == "" {
			state = "failed"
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
	rpcID any,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}

	task, msg, err := s.initTask(cfg, params)
	if err != nil {
		if wrapJSONRPC {
			writeRPCError(w, rpcID, -32602, err.Error())
		} else {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		}
		return
	}
	unlock, lockErr := s.lockContext(r.Context(), task.ContextID)
	if lockErr != nil {
		s.finalizeTask(task, "canceled", "", "request canceled while waiting for context lock")
		if wrapJSONRPC {
			writeRPCError(w, rpcID, -32000, lockErr.Error())
		} else {
			writeJSON(w, http.StatusRequestTimeout, map[string]string{"error": lockErr.Error()})
		}
		return
	}
	defer unlock()

	binding, err := s.ensureContextSession(r.Context(), cfg, task.ContextID)
	if err != nil {
		if wrapJSONRPC {
			writeRPCError(w, rpcID, -32000, err.Error())
		} else {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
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
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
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

	// Emit initial working status update.
	emit(A2AStreamEvent{
		StatusUpdate: &A2AStatusUpdateEvent{
			TaskID:    task.ID,
			ContextID: task.ContextID,
			Status:    task.Status,
			Final:     false,
		},
	})

	artifactID := "art_" + uuid.Must(uuid.NewV7()).String()

	if subErr != nil {
		// Graceful fallback when /api/event is unavailable: send + wait + emit single artifact.
		if err := s.opencode.SendPrompt(r.Context(), binding.SessionID, promptText, files); err != nil {
			s.finalizeTask(task, "failed", "", err.Error())
			emit(A2AStreamEvent{StatusUpdate: &A2AStatusUpdateEvent{TaskID: task.ID, ContextID: task.ContextID, Status: task.Status, Final: true}})
			return
		}
		if err := s.opencode.WaitSession(r.Context(), binding.SessionID); err != nil {
			s.finalizeTask(task, "failed", "", err.Error())
			emit(A2AStreamEvent{StatusUpdate: &A2AStatusUpdateEvent{TaskID: task.ID, ContextID: task.ContextID, Status: task.Status, Final: true}})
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
						Parts:      []A2APart{{Type: "text", Text: replyText}},
					},
					Append:    false,
					LastChunk: true,
				},
			})
		}
		finalState := "completed"
		if outcome == "failed" || (errMsg != "" && replyText == "") {
			finalState = "failed"
		} else if outcome == "interrupted" {
			finalState = "canceled"
		}
		s.finalizeTask(task, finalState, replyText, errMsg)
		emit(A2AStreamEvent{StatusUpdate: &A2AStatusUpdateEvent{TaskID: task.ID, ContextID: task.ContextID, Status: task.Status, Final: true}})
		return
	}
	defer evStream.Close()

	// Fire prompt right after event stream is attached.
	if err := s.opencode.SendPrompt(r.Context(), binding.SessionID, promptText, files); err != nil {
		s.finalizeTask(task, "failed", "", err.Error())
		emit(A2AStreamEvent{StatusUpdate: &A2AStatusUpdateEvent{TaskID: task.ID, ContextID: task.ContextID, Status: task.Status, Final: true}})
		return
	}

	var acc strings.Builder
	emittedAny := false
	finalState := "failed"
	finalErr := "event stream terminated before execution completed"
	sawTerminal := false

	for {
		ev, err := evStream.Next()
		if err != nil {
			if r.Context().Err() != nil {
				finalState = "canceled"
				finalErr = "client disconnected"
				_, _ = s.opencode.InterruptSession(context.Background(), binding.SessionID)
			} else if err != io.EOF {
				finalState = "failed"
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
							Parts:      []A2APart{{Type: "text", Text: body.Delta}},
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
							Parts:      []A2APart{{Type: "text", Text: body.Text}},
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
			finalState = "completed"
			finalErr = ""
			sawTerminal = true
			goto finished
		case "session.execution.failed":
			finalState = "failed"
			if body.Error != nil {
				finalErr = body.Error.String()
			}
			sawTerminal = true
			goto finished
		case "session.execution.interrupted":
			finalState = "canceled"
			finalErr = ""
			sawTerminal = true
			goto finished
		}
	}

finished:
	if !sawTerminal && finalState == "failed" {
		_, _ = s.opencode.InterruptSession(context.Background(), binding.SessionID)
	}
	fullText := acc.String()
	// If stream ended cleanly with no deltas (e.g., cached or fast completion), fetch final reply.
	if fullText == "" && finalState == "completed" {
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
							Parts:      []A2APart{{Type: "text", Text: fullText}},
						},
						Append:    false,
						LastChunk: true,
					},
				})
			}
		}
	} else if emittedAny {
		// Emit zero-length closing chunk marker so streaming A2A clients know artifact is complete.
		emit(A2AStreamEvent{
			ArtifactUpdate: &A2AArtifactUpdateEvent{
				TaskID:    task.ID,
				ContextID: task.ContextID,
				Artifact: A2AArtifact{
					ArtifactID: artifactID,
					Name:       "response",
					Parts:      []A2APart{{Type: "text", Text: ""}},
				},
				Append:    true,
				LastChunk: true,
			},
		})
	}

	s.finalizeTask(task, finalState, fullText, finalErr)
	emit(A2AStreamEvent{
		StatusUpdate: &A2AStatusUpdateEvent{
			TaskID:    task.ID,
			ContextID: task.ContextID,
			Status:    task.Status,
			Final:     true,
		},
	})
}

func (s *Server) finalizeTask(task *A2ATask, state, replyText, errMsg string) {
	nowTS := s.now().UTC().Format(time.RFC3339Nano)
	var statusMsg *A2AMessage
	if replyText != "" {
		statusMsg = &A2AMessage{
			MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
			Role:      "agent",
			ContextID: task.ContextID,
			TaskID:    task.ID,
			Parts:     []A2APart{{Type: "text", Text: replyText}},
		}
		task.Artifacts = []A2AArtifact{
			{
				ArtifactID: "art_" + uuid.Must(uuid.NewV7()).String(),
				Name:       "response",
				Parts:      []A2APart{{Type: "text", Text: replyText}},
			},
		}
		task.History = append(task.History, *statusMsg)
	} else if errMsg != "" {
		statusMsg = &A2AMessage{
			MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
			Role:      "agent",
			ContextID: task.ContextID,
			TaskID:    task.ID,
			Parts:     []A2APart{{Type: "text", Text: errMsg}},
		}
	}
	task.Status = A2ATaskStatus{
		State:     state,
		Message:   statusMsg,
		Timestamp: nowTS,
	}
	s.state.PutTask(task)
}

func (s *Server) cancelA2ATask(ctx context.Context, taskID string) (*A2ATask, error) {
	nowTS := s.now().UTC().Format(time.RFC3339Nano)
	task, transitioned, exists := s.state.CancelTask(taskID, nowTS)
	if !exists {
		return nil, fmt.Errorf("task not found")
	}
	if !transitioned {
		// Task was already in a terminal state (completed/failed/canceled); return it untouched.
		return task, nil
	}
	if sessID, ok := task.Metadata["session_id"].(string); ok && sessID != "" {
		_, _ = s.opencode.InterruptSession(ctx, sessID)
	}
	return task, nil
}
