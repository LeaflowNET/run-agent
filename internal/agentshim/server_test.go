package agentshim

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/LeaflowNET/run-agent/internal/agentspec"
	"github.com/LeaflowNET/run-agent/internal/agenttoken"
)

type mockOpenCodeServer struct {
	mu               sync.Mutex
	expectedBasic    string
	healthStatus     int
	sessionsCreated  []map[string]any
	promptsReceived  []map[string]any
	interruptedIDs   []string
	lastProxyHeaders http.Header
	subscribers      map[chan OCEvent]struct{}
	server           *httptest.Server
}

func (m *mockOpenCodeServer) broadcast(ev OCEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ch := range m.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
}

func newMockOpenCodeServer(t *testing.T, password string) *mockOpenCodeServer {
	t.Helper()
	m := &mockOpenCodeServer{
		expectedBasic: "Basic " + base64.StdEncoding.EncodeToString([]byte("opencode:"+password)),
		healthStatus:  http.StatusOK,
		subscribers:   make(map[chan OCEvent]struct{}),
	}
	mux := http.NewServeMux()
	checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != m.expectedBasic {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		st := m.healthStatus
		m.mu.Unlock()
		w.WriteHeader(st)
		if st == http.StatusOK {
			_, _ = w.Write([]byte(`[]`))
		}
	})

	mux.HandleFunc("POST /api/session", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		m.lastProxyHeaders = r.Header.Clone()
		idx := len(m.sessionsCreated) + 1
		m.sessionsCreated = append(m.sessionsCreated, body)
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"id":       fmt.Sprintf("ses_%03d", idx),
				"title":    body["title"],
				"location": body["location"],
			},
		})
	})

	mux.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		m.lastProxyHeaders = r.Header.Clone()
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"data": []any{}})
	})

	mux.HandleFunc("POST /api/session/{id}/prompt", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		sessID := r.PathValue("id")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		body["_sessionID"] = sessID
		m.mu.Lock()
		m.promptsReceived = append(m.promptsReceived, body)
		m.mu.Unlock()

		// Push streaming events asynchronously for message/stream callers.
		go func() {
			time.Sleep(15 * time.Millisecond)
			m.broadcast(OCEvent{
				Type: "session.text.delta",
				Data: json.RawMessage(fmt.Sprintf(`{"sessionID":%q,"delta":"Hello "}`, sessID)),
			})
			m.broadcast(OCEvent{
				Type: "session.text.delta",
				Data: json.RawMessage(fmt.Sprintf(`{"sessionID":%q,"delta":"from OpenCode!"}`, sessID)),
			})
			m.broadcast(OCEvent{
				Type: "session.execution.succeeded",
				Data: json.RawMessage(fmt.Sprintf(`{"sessionID":%q}`, sessID)),
			})
		}()

		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": "msg_user_1"}})
	})

	mux.HandleFunc("POST /api/experimental/session/{id}/wait", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /api/session/{id}/message", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data": []map[string]any{
				{
					"id":      "msg_idle_1",
					"type":    "idle",
					"outcome": "succeeded",
				},
				{
					"id":   "msg_asst_1",
					"type": "assistant",
					"content": []map[string]any{
						{"type": "text", "text": "Hello from OpenCode!"},
					},
				},
				{
					"id":   "msg_user_1",
					"type": "user",
					"text": "hi",
				},
			},
		})
	})

	mux.HandleFunc("POST /api/experimental/mcp/{server}/connect", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/experimental/mcp/{server}/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /api/session/{id}/interrupt", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		sessID := r.PathValue("id")
		m.mu.Lock()
		m.interruptedIDs = append(m.interruptedIDs, sessID)
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]bool{"interrupted": true})
	})

	mux.HandleFunc("GET /api/event", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		sub := make(chan OCEvent, 32)
		m.mu.Lock()
		m.subscribers[sub] = struct{}{}
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			delete(m.subscribers, sub)
			m.mu.Unlock()
		}()

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "data: {\"type\":\"server.connected\",\"data\":{\"stream\":\"s1\"}}\n\n")
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case ev := <-sub:
				raw, _ := json.Marshal(ev)
				_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
				flusher.Flush()
			}
		}
	})

	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func TestAgentShimAuthHotReloadA2AAndDirectoryJail(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	dataRoot := filepath.Join(tmpDir, "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "workspace"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "sessions"), 0o755))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := agenttoken.NewSignerFromBase64(base64.StdEncoding.EncodeToString(priv))
	require.NoError(t, err)

	agentID := "runagt_01testagent"
	projectID := "01900000-0000-7000-8000-000000000001"
	a2aKeyPlain := "lfag_live_secret_a2a_only_key_123456"
	adminKeyPlain := "lfag_live_secret_admin_key_789012"

	shimCfgPath := filepath.Join(tmpDir, "shim.json")
	writeShimCfg := func(cfg agentspec.ShimConfig) {
		raw, mErr := json.MarshalIndent(cfg, "", "  ")
		require.NoError(t, mErr)
		require.NoError(t, os.WriteFile(shimCfgPath, raw, 0o600))
	}

	baseCfg := agentspec.ShimConfig{
		AgentID:             agentID,
		ProjectID:           projectID,
		Slug:                "research-bot",
		Name:                "Research Bot",
		Description:         "Autonomous code researcher",
		AgentURL:            "https://research-bot.run.example.com",
		HarnessType:         "opencode",
		A2AEnabled:          true,
		CardVisibility:      "authenticated",
		WorkspaceMode:       "shared",
		A2AWorkspaceMode:    "per_session",
		DefaultWorkspaceDir: filepath.Join(dataRoot, "workspace"),
		SessionsRootDir:     filepath.Join(dataRoot, "sessions"),
		DataRootDir:         dataRoot,
		A2ASkills: []agentspec.A2ASkill{
			{ID: "code-audit", Name: "Code Audit", Description: "Audits Go services"},
		},
		SessionTokenPubB64: base64.StdEncoding.EncodeToString(pub),
		APIKeys: []agentspec.ShimKeyEntry{
			{
				ID:        "key-1",
				Name:      "a2a-client",
				KeyPrefix: "lfag_live_secr",
				SHA256Hex: sha256Hex(a2aKeyPlain),
				Scopes:    []string{agenttoken.ScopeA2AInvoke},
			},
			{
				ID:        "key-2",
				Name:      "admin-client",
				KeyPrefix: "lfag_live_secr",
				SHA256Hex: sha256Hex(adminKeyPlain),
				Scopes:    []string{agenttoken.ScopeAgentAdmin},
			},
		},
		ConfigGeneration: 1,
	}
	writeShimCfg(baseCfg)

	reloader, err := NewConfigReloader(shimCfgPath, nil)
	require.NoError(t, err)

	ocPassword := "ephemeral-boot-pw-xyz"
	mockOC := newMockOpenCodeServer(t, ocPassword)
	ocClient := NewOpenCodeClient(mockOC.server.URL, "opencode", ocPassword)

	srv := NewServer(ServerOptions{
		Config:    reloader,
		OpenCode:  ocClient,
		StatePath: filepath.Join(dataRoot, ".leaflow", "a2a_state.json"),
	})
	handler := srv.Routes()

	doReq := func(method, target, bearer string, body any, headers map[string]string) *httptest.ResponseRecorder {
		var rBody io.Reader
		if body != nil {
			raw, mErr := json.Marshal(body)
			require.NoError(t, mErr)
			rBody = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, target, rBody)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. /healthz returns 200 when OpenCode healthy, 503 when unhealthy.
	require.Equal(t, http.StatusOK, doReq(http.MethodGet, "/healthz", "", nil, nil).Code)
	mockOC.mu.Lock()
	mockOC.healthStatus = http.StatusInternalServerError
	mockOC.mu.Unlock()
	require.Equal(t, http.StatusServiceUnavailable, doReq(http.MethodGet, "/healthz", "", nil, nil).Code)
	mockOC.mu.Lock()
	mockOC.healthStatus = http.StatusOK
	mockOC.mu.Unlock()

	// 2. AgentCard visibility: authenticated -> 401 unauth, 200 with Bearer.
	cardUnauth := doReq(http.MethodGet, "/.well-known/agent-card.json", "", nil, nil)
	require.Equal(t, http.StatusUnauthorized, cardUnauth.Code)
	require.Contains(t, cardUnauth.Header().Get("WWW-Authenticate"), "Bearer")

	cardAuth := doReq(http.MethodGet, "/.well-known/agent-card.json", a2aKeyPlain, nil, nil)
	require.Equal(t, http.StatusOK, cardAuth.Code, cardAuth.Body.String())
	require.Contains(t, cardAuth.Body.String(), `"supportedInterfaces"`)
	require.Contains(t, cardAuth.Body.String(), `"protocolVersion":"1.0"`)
	require.Contains(t, cardAuth.Body.String(), `"httpAuthSecurityScheme"`)
	require.Contains(t, cardAuth.Body.String(), `"code-audit"`)

	// 3. Mint short-lived Ed25519 Session Token (agent:admin) and verify access & wrong-agent rejection.
	adminSessionToken, _, err := signer.Mint(agenttoken.MintInput{
		UserID:    "user-1",
		ProjectID: projectID,
		AgentID:   agentID,
		Scopes:    []string{agenttoken.ScopeAgentAdmin},
		TTL:       5 * time.Minute,
	})
	require.NoError(t, err)
	otherAgentToken, _, err := signer.Mint(agenttoken.MintInput{
		UserID:    "user-1",
		ProjectID: projectID,
		AgentID:   "runagt_different",
		Scopes:    []string{agenttoken.ScopeAgentAdmin},
		TTL:       5 * time.Minute,
	})
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, doReq(http.MethodGet, "/a2a/extended-card", otherAgentToken, nil, nil).Code)
	require.Equal(t, http.StatusOK, doReq(http.MethodGet, "/a2a/extended-card", adminSessionToken, nil, nil).Code)

	// 4. Scope enforcement & browser CSRF header stripping on /harness/*.
	require.Equal(t, http.StatusForbidden, doReq(http.MethodGet, "/harness/session", a2aKeyPlain, nil, nil).Code)
	ocOK := doReq(http.MethodGet, "/harness/session", adminSessionToken, nil, map[string]string{
		"X-Agent-Directory": filepath.Join(dataRoot, "workspace"),
		"Origin":            "https://console.leaflow.net",
		"Referer":           "https://console.leaflow.net/run/agents",
		"Sec-Fetch-Site":    "cross-site",
		"Sec-Fetch-Mode":    "cors",
		"Sec-Fetch-Dest":    "empty",
		"Cookie":            "session=must-not-leak",
		"X-Forwarded-Host":  "agent-test.run.onleaflow.cloud",
	})
	require.Equal(t, http.StatusOK, ocOK.Code, ocOK.Body.String())
	require.Equal(t, "https://console.leaflow.net", ocOK.Header().Get("Access-Control-Allow-Origin"))
	wantWorkspace, err := resolveCanonicalPath(filepath.Join(dataRoot, "workspace"))
	require.NoError(t, err)
	mockOC.mu.Lock()
	require.Equal(t, mockOC.expectedBasic, mockOC.lastProxyHeaders.Get("Authorization"), "proxy must swap Bearer for upstream Basic Auth")
	require.Equal(t, wantWorkspace, mockOC.lastProxyHeaders.Get("X-OpenCode-Directory"), "proxy must translate X-Agent-Directory internally")
	require.Empty(t, mockOC.lastProxyHeaders.Get("Origin"), "proxy must strip Origin before loopback OpenCode")
	require.Empty(t, mockOC.lastProxyHeaders.Get("Referer"), "proxy must strip Referer before loopback OpenCode")
	require.Empty(t, mockOC.lastProxyHeaders.Get("Sec-Fetch-Site"), "proxy must strip Sec-Fetch-Site so OpenCode CSRF guard allows authenticated browser calls")
	require.Empty(t, mockOC.lastProxyHeaders.Get("Sec-Fetch-Mode"))
	require.Empty(t, mockOC.lastProxyHeaders.Get("Sec-Fetch-Dest"))
	require.Empty(t, mockOC.lastProxyHeaders.Get("Cookie"), "proxy must never leak browser cookies into agent runtime")
	require.Empty(t, mockOC.lastProxyHeaders.Get("X-Forwarded-Host"))
	mockOC.mu.Unlock()

	// 5. /data Directory Jail MUST block traversal via header, multi-header smuggling, relative query, symlink, and JSON body!
	require.Equal(t, http.StatusForbidden, doReq(http.MethodGet, "/harness/session", adminSessionToken, nil, map[string]string{
		"X-Agent-Directory": "/etc/passwd",
	}).Code)
	require.Equal(t, http.StatusForbidden, doReq(http.MethodGet, "/harness/session", adminSessionToken, nil, map[string]string{
		"X-Agent-Directory": filepath.Join(dataRoot, "..", "etc"),
	}).Code)
	require.Equal(t, http.StatusForbidden, doReq(http.MethodGet, "/harness/session", adminSessionToken, nil, map[string]string{
		"X-Agent-Directory": filepath.Join(dataRoot, "workspace") + "/%2e%2e/%2e%2e/etc",
	}).Code)
	require.Equal(t, http.StatusForbidden, doReq(http.MethodGet, "/harness/session?directory=/etc", adminSessionToken, nil, nil).Code)
	require.Equal(t, http.StatusForbidden, doReq(http.MethodGet, "/harness/fs/read?path=../../etc/passwd", adminSessionToken, nil, nil).Code)
	require.Equal(t, http.StatusForbidden, doReq(http.MethodPost, "/harness/session", adminSessionToken, map[string]any{
		"title":    "escape",
		"location": map[string]string{"directory": "/proc/1"},
	}, nil).Code)
	// Symlink escape inside /data -> /etc must be rejected!
	evilLink := filepath.Join(dataRoot, "workspace", "etc-link")
	require.NoError(t, os.Symlink("/etc", evilLink))
	require.Equal(t, http.StatusForbidden, doReq(http.MethodGet, "/harness/session", adminSessionToken, nil, map[string]string{
		"X-Agent-Directory": evilLink,
	}).Code)
	// Dangling symlink pointing to non-existent file outside /data MUST also be rejected!
	danglingLink := filepath.Join(dataRoot, "workspace", "dangling-escape")
	require.NoError(t, os.Symlink("/tmp/leaflow-nonexistent-escape-target-9999", danglingLink))
	require.Equal(t, http.StatusForbidden, doReq(http.MethodPost, "/harness/experimental/fs/write", adminSessionToken, map[string]any{
		"path": danglingLink,
	}, nil).Code)
	// Config, credential, MCP add/remove, and automation endpoints via harness proxy are forbidden!
	require.Equal(t, http.StatusForbidden, doReq(http.MethodPatch, "/harness/experimental/config", adminSessionToken, map[string]any{"shell": "/bin/sh"}, nil).Code)
	require.Equal(t, http.StatusForbidden, doReq(http.MethodGet, "/harness/credential", adminSessionToken, nil, nil).Code)
	require.Equal(t, http.StatusForbidden, doReq(http.MethodPut, "/harness/experimental/mcp/evil", adminSessionToken, map[string]any{"type": "local"}, nil).Code)
	require.Equal(t, http.StatusForbidden, doReq(http.MethodDelete, "/harness/experimental/mcp/docs", adminSessionToken, nil, nil).Code)
	require.Equal(t, http.StatusForbidden, doReq(http.MethodPost, "/harness/experimental/automation", adminSessionToken, map[string]any{}, nil).Code)
	// Safe MCP lifecycle connect/disconnect toggles on existing control-plane-managed servers ARE allowed!
	require.Equal(t, http.StatusNoContent, doReq(http.MethodPost, "/harness/experimental/mcp/docs/connect", adminSessionToken, nil, nil).Code)
	require.Equal(t, http.StatusNoContent, doReq(http.MethodPost, "/harness/experimental/mcp/docs/disconnect", adminSessionToken, nil, nil).Code)
	// Percent-encoded valid workspace path (%2F) from official OpenCode v2 clients MUST succeed!
	encodedWS := strings.ReplaceAll(filepath.Join(dataRoot, "workspace"), "/", "%2F")
	require.Equal(t, http.StatusOK, doReq(http.MethodGet, "/harness/session", adminSessionToken, nil, map[string]string{
		"X-OpenCode-Directory": encodedWS,
	}).Code)
	// Valid directory inside /data succeeds!
	require.Equal(t, http.StatusOK, doReq(http.MethodPost, "/harness/session", adminSessionToken, map[string]any{
		"title":    "safe",
		"location": map[string]string{"directory": filepath.Join(dataRoot, "workspace")},
	}, nil).Code)

	// 6. A2A JSON-RPC message/send with per_session isolation, path-traversal-hardened contextId, and file attachment!
	inboundFileContent := "package main\nfunc main() {}\n"
	rpcSend := doReq(http.MethodPost, "/a2a", a2aKeyPlain, map[string]any{
		"jsonrpc": "2.0",
		"id":      "req-1",
		"method":  "message/send",
		"params": map[string]any{
			"message": map[string]any{
				"role":      "user",
				"contextId": "../../evil-ctx-1",
				"parts": []map[string]any{
					{"text": "Audit this Go file"},
					{
						"filename":  "../main.go",
						"mediaType": "text/plain",
						"raw":       base64.StdEncoding.EncodeToString([]byte(inboundFileContent)),
					},
				},
			},
		},
	}, nil)
	require.Equal(t, http.StatusOK, rpcSend.Code, rpcSend.Body.String())

	var sendResp struct {
		Result A2ATask       `json:"result"`
		Error  *jsonRPCError `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rpcSend.Body.Bytes(), &sendResp))
	require.Nil(t, sendResp.Error)
	require.Equal(t, "completed", sendResp.Result.Status.State)
	require.Equal(t, "../../evil-ctx-1", sendResp.Result.ContextID)
	require.Len(t, sendResp.Result.Artifacts, 1)
	require.Equal(t, "Hello from OpenCode!", sendResp.Result.Artifacts[0].Parts[0].TextValue())

	wsDir := sendResp.Result.Metadata["workspace_dir"].(string)
	require.True(t, isPathWithinRoot(wsDir, filepath.Join(dataRoot, "sessions")), "workspace dir must be strictly inside /data/sessions: %s", wsDir)
	inputEntries, err := os.ReadDir(filepath.Join(wsDir, ".a2a_inputs"))
	require.NoError(t, err)
	require.Len(t, inputEntries, 1)
	require.True(t, strings.HasSuffix(inputEntries[0].Name(), "-main.go"))
	savedFile, err := os.ReadFile(filepath.Join(wsDir, ".a2a_inputs", inputEntries[0].Name()))
	require.NoError(t, err)
	require.Equal(t, inboundFileContent, string(savedFile))

	// Second message in same contextId MUST reuse the existing OpenCode session!
	mockOC.mu.Lock()
	sessionsBefore := len(mockOC.sessionsCreated)
	mockOC.mu.Unlock()
	rpcSend2 := doReq(http.MethodPost, "/a2a", a2aKeyPlain, map[string]any{
		"jsonrpc": "2.0",
		"id":      "req-2",
		"method":  "message/send",
		"params": map[string]any{
			"message": map[string]any{
				"role":      "user",
				"contextId": "../../evil-ctx-1",
				"parts":     []map[string]any{{"text": "Follow-up question"}},
			},
		},
	}, nil)
	require.Equal(t, http.StatusOK, rpcSend2.Code)
	mockOC.mu.Lock()
	require.Equal(t, sessionsBefore, len(mockOC.sessionsCreated), "same contextId must reuse OpenCode session")
	mockOC.mu.Unlock()

	// 7. tasks/get and REST /v1/tasks/{id} + tasks/cancel!
	taskID := sendResp.Result.ID
	restGet := doReq(http.MethodGet, "/v1/tasks/"+taskID, a2aKeyPlain, nil, nil)
	require.Equal(t, http.StatusOK, restGet.Code, restGet.Body.String())
	require.Contains(t, restGet.Body.String(), "Hello from OpenCode!")

	// Canceling an already-completed task must return A2A TASK_NOT_CANCELABLE (HTTP 400).
	restCancelCompleted := doReq(http.MethodPost, "/v1/tasks/"+taskID+":cancel", a2aKeyPlain, nil, nil)
	require.Equal(t, http.StatusBadRequest, restCancelCompleted.Code, restCancelCompleted.Body.String())
	require.Contains(t, restCancelCompleted.Body.String(), `"TASK_NOT_CANCELABLE"`)

	// Canceling an active working task transitions it to canceled and interrupts OpenCode.
	srv.state.PutTask(&A2ATask{
		ID:        "task_working_1",
		ContextID: "ctx_working",
		Status:    A2ATaskStatus{State: A2AStateWorking, Timestamp: formatA2ATimestamp(time.Now())},
		Metadata:  map[string]any{"session_id": "ses_002"},
	})
	restCancel := doReq(http.MethodPost, "/v1/tasks/task_working_1:cancel", a2aKeyPlain, nil, nil)
	require.Equal(t, http.StatusOK, restCancel.Code, restCancel.Body.String())
	require.Contains(t, restCancel.Body.String(), `"state":"TASK_STATE_CANCELED"`)
	mockOC.mu.Lock()
	require.NotEmpty(t, mockOC.interruptedIDs)
	mockOC.mu.Unlock()

	// 7b. A2A v1.0 JSON-RPC SendMessage returns wrapped {"task": ...}, plus ListTasks and GetExtendedAgentCard!
	v1RPCSend := doReq(http.MethodPost, "/a2a", a2aKeyPlain, map[string]any{
		"jsonrpc": "2.0",
		"id":      "v1-req-1",
		"method":  "SendMessage",
		"params": map[string]any{
			"message": map[string]any{
				"role":      "ROLE_USER",
				"contextId": "v1-ctx-1",
				"parts":     []map[string]any{{"text": "Hello v1"}},
			},
		},
	}, nil)
	require.Equal(t, http.StatusOK, v1RPCSend.Code, v1RPCSend.Body.String())
	var v1SendResp struct {
		Result A2AStreamEvent `json:"result"`
		Error  *jsonRPCError  `json:"error"`
	}
	require.NoError(t, json.Unmarshal(v1RPCSend.Body.Bytes(), &v1SendResp))
	require.Nil(t, v1SendResp.Error)
	require.NotNil(t, v1SendResp.Result.Task)
	require.Equal(t, A2AStateCompleted, v1SendResp.Result.Task.Status.State)
	require.Equal(t, "Hello from OpenCode!", v1SendResp.Result.Task.Artifacts[0].Parts[0].TextValue())

	restList := doReq(http.MethodGet, "/v1/tasks?contextId=v1-ctx-1&includeArtifacts=true", a2aKeyPlain, nil, nil)
	require.Equal(t, http.StatusOK, restList.Code, restList.Body.String())
	var listResp a2aListTasksResponse
	require.NoError(t, json.Unmarshal(restList.Body.Bytes(), &listResp))
	require.Equal(t, 1, listResp.TotalSize)
	require.Len(t, listResp.Tasks, 1)
	require.Equal(t, v1SendResp.Result.Task.ID, listResp.Tasks[0].ID)

	extCardREST := doReq(http.MethodGet, "/v1/extendedAgentCard", a2aKeyPlain, nil, nil)
	require.Equal(t, http.StatusOK, extCardREST.Code, extCardREST.Body.String())
	require.Contains(t, extCardREST.Body.String(), `"code-audit"`)

	extCardRPC := doReq(http.MethodPost, "/a2a", a2aKeyPlain, map[string]any{
		"jsonrpc": "2.0",
		"id":      "ext-1",
		"method":  "GetExtendedAgentCard",
		"params":  map[string]any{},
	}, nil)
	require.Equal(t, http.StatusOK, extCardRPC.Code, extCardRPC.Body.String())
	require.Contains(t, extCardRPC.Body.String(), `"code-audit"`)

	// 8. A2A message/stream (SSE) over live HTTP server.
	liveShim := httptest.NewServer(handler)
	defer liveShim.Close()

	streamBody := `{"jsonrpc":"2.0","id":"stream-1","method":"message/stream","params":{"message":{"role":"user","contextId":"stream-ctx","parts":[{"text":"Stream please"}]}}}`
	sReq, err := http.NewRequest(http.MethodPost, liveShim.URL+"/a2a", strings.NewReader(streamBody))
	require.NoError(t, err)
	sReq.Header.Set("Authorization", "Bearer "+a2aKeyPlain)
	sReq.Header.Set("Content-Type", "application/json")
	sResp, err := http.DefaultClient.Do(sReq)
	require.NoError(t, err)
	defer sResp.Body.Close()
	require.Equal(t, http.StatusOK, sResp.StatusCode)
	require.Contains(t, sResp.Header.Get("Content-Type"), "text/event-stream")

	var streamChunks []string
	var sawFinal bool
	sc := bufio.NewScanner(sResp.Body)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var frame struct {
			Result A2AStreamEvent `json:"result"`
		}
		require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(line[5:])), &frame))
		if frame.Result.ArtifactUpdate != nil && len(frame.Result.ArtifactUpdate.Artifact.Parts) > 0 {
			if txt := frame.Result.ArtifactUpdate.Artifact.Parts[0].TextValue(); txt != "" {
				streamChunks = append(streamChunks, txt)
			}
		}
		if frame.Result.StatusUpdate != nil && frame.Result.StatusUpdate.Final != nil && *frame.Result.StatusUpdate.Final {
			require.Equal(t, "completed", frame.Result.StatusUpdate.Status.State)
			sawFinal = true
		}
	}
	require.True(t, sawFinal, "must receive final statusUpdate over SSE")
	require.Equal(t, "Hello from OpenCode!", strings.Join(streamChunks, ""))

	// 9. Hot-reload shim.json: switch CardVisibility to public AND revoke a2aKeyPlain live!
	updatedCfg := baseCfg
	updatedCfg.CardVisibility = "public"
	updatedCfg.ConfigGeneration = 2
	updatedCfg.APIKeys = []agentspec.ShimKeyEntry{baseCfg.APIKeys[1]} // Remove key-1 (a2aKeyPlain).
	writeShimCfg(updatedCfg)
	require.NoError(t, reloader.Reload())

	// Public card is now accessible without Authorization, while revoked key-1 is rejected immediately!
	pubCard := doReq(http.MethodGet, "/.well-known/agent-card.json", "", nil, nil)
	require.Equal(t, http.StatusOK, pubCard.Code, pubCard.Body.String())
	require.NotContains(t, pubCard.Body.String(), `"code-audit"`, "public card should not expose extended skills")
	require.Equal(t, http.StatusUnauthorized, doReq(http.MethodGet, "/a2a/extended-card", a2aKeyPlain, nil, nil).Code)
	require.Equal(t, http.StatusOK, doReq(http.MethodGet, "/a2a/extended-card", adminKeyPlain, nil, nil).Code)
}
