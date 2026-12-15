package agentshim

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/LeaflowNET/run-agent/internal/agentspec"
	"github.com/LeaflowNET/run-agent/internal/agenttoken"
)

func TestValidatePushURLSSRF(t *testing.T) {
	t.Parallel()

	blocked := []string{
		"",
		"ftp://hooks.example.com/a2a",
		"http://hooks.example.com/a2a",
		"https://localhost/hook",
		"https://sub.localhost/hook",
		"https://service.local/hook",
		"https://metadata.google.internal/computeMetadata/v1",
		"https://127.0.0.1/hook",
		"https://[::1]/hook",
		"https://10.0.0.1/hook",
		"https://172.16.0.5/hook",
		"https://192.168.1.10/hook",
		"https://100.64.1.2/hook",         // CGNAT
		"https://169.254.169.254/latest",  // Cloud metadata IMDS
		"https://user:pass@hooks.example.com/a2a",
		"https://0.0.0.0/hook",
	}
	for _, u := range blocked {
		require.Error(t, ValidatePushURL(u, false), "expected URL %q to be blocked", u)
	}

	require.NoError(t, ValidatePushURL("https://hooks.example.com/a2a/callback", false))
	require.NoError(t, ValidatePushURL("https://1.1.1.1/hook", false))
	require.NoError(t, ValidatePushURL("http://127.0.0.1:8080/hook", true))
}

func TestCloneA2ATaskDeepCopyIsolation(t *testing.T) {
	t.Parallel()

	orig := &A2ATask{
		ID:        "task_1",
		ContextID: "ctx_1",
		Status: A2ATaskStatus{
			State:     A2AStateInputRequired,
			Timestamp: formatA2ATimestamp(time.Now()),
			Message: &A2AMessage{
				MessageID: "msg_1",
				Role:      A2ARoleAgent,
				Parts: []A2APart{
					newTextPart("Approve?"),
					{Data: map[string]any{"nested": map[string]any{"k": "v"}, "list": []string{"a", "b"}}},
				},
			},
		},
		Artifacts: []A2AArtifact{
			{ArtifactID: "art_1", Parts: []A2APart{newTextPart("hello")}},
		},
		History: []A2AMessage{
			{MessageID: "msg_0", Role: A2ARoleUser, Parts: []A2APart{newTextPart("hi")}},
		},
		Metadata: map[string]any{"agent_id": "agt_1", "tags": []string{"x"}},
	}

	cp := cloneA2ATask(orig)
	*cp.Status.Message.Parts[0].Text = "MUTATED"
	cp.Status.Message.Parts[1].Data.(map[string]any)["nested"].(map[string]any)["k"] = "MUTATED"
	cp.Status.Message.Parts[1].Data.(map[string]any)["list"].([]string)[0] = "MUTATED"
	*cp.Artifacts[0].Parts[0].Text = "MUTATED"
	*cp.History[0].Parts[0].Text = "MUTATED"
	cp.Metadata["agent_id"] = "MUTATED"
	cp.Metadata["tags"].([]string)[0] = "MUTATED"

	require.Equal(t, "Approve?", orig.Status.Message.Parts[0].TextValue())
	require.Equal(t, "v", orig.Status.Message.Parts[1].Data.(map[string]any)["nested"].(map[string]any)["k"])
	require.Equal(t, "a", orig.Status.Message.Parts[1].Data.(map[string]any)["list"].([]string)[0])
	require.Equal(t, "hello", orig.Artifacts[0].Parts[0].TextValue())
	require.Equal(t, "hi", orig.History[0].Parts[0].TextValue())
	require.Equal(t, "agt_1", orig.Metadata["agent_id"])
	require.Equal(t, "x", orig.Metadata["tags"].([]string)[0])
}

func TestA2APushNotificationsInlineDeliveryRetryAndPersistence(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	dataRoot := filepath.Join(tmpDir, "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "workspace"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "sessions"), 0o755))

	a2aKey := "lfag_live_push_test_key"
	ocPass := "push-oc-pw"
	mockOC := newMockOpenCodeServer(t, ocPass)

	// Webhook receiver: fail the first request with HTTP 500 to prove retry, then accept all subsequent deliveries.
	type receivedHook struct {
		Token   string
		Auth    string
		Payload A2AStreamEvent
	}
	var hookMu sync.Mutex
	var hooks []receivedHook
	var attempts atomic.Int32
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var ev A2AStreamEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hookMu.Lock()
		hooks = append(hooks, receivedHook{
			Token:   r.Header.Get("X-A2A-Notification-Token"),
			Auth:    r.Header.Get("Authorization"),
			Payload: ev,
		})
		hookMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	statePath := filepath.Join(dataRoot, ".leaflow", "a2a_state.json")
	shimCfgPath := filepath.Join(tmpDir, "shim.json")
	cfg := agentspec.ShimConfig{
		AgentID:             "agt_push_test",
		ProjectID:           "01900000-0000-7000-8000-000000000001",
		Slug:                "push-agent",
		Name:                "Push Agent",
		HarnessType:         "opencode",
		A2AEnabled:          true,
		CardVisibility:      "public",
		WorkspaceMode:       "shared",
		A2AWorkspaceMode:    "per_session",
		DefaultWorkspaceDir: filepath.Join(dataRoot, "workspace"),
		SessionsRootDir:     filepath.Join(dataRoot, "sessions"),
		DataRootDir:         dataRoot,
		APIKeys: []agentspec.ShimKeyEntry{
			{
				ID:        "key-1",
				Name:      "a2a",
				KeyPrefix: "lfag_live_push",
				SHA256Hex: sha256Hex(a2aKey),
				Scopes:    []string{agenttoken.ScopeA2AInvoke},
			},
		},
	}
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(shimCfgPath, raw, 0o600))
	reloader, err := NewConfigReloader(shimCfgPath, nil)
	require.NoError(t, err)

	srv := NewServer(ServerOptions{
		Config:            reloader,
		OpenCode:          NewOpenCodeClient(mockOC.server.URL, "opencode", ocPass),
		StatePath:         statePath,
		EventHubIdleGrace: 50 * time.Millisecond,
		PushOptions: &PushDispatcherOptions{
			AllowInsecureLocal: true,
			RetryBackoffs:      []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond},
		},
	})
	defer srv.Close()

	handler := srv.Routes()
	sendBody := map[string]any{
		"message": map[string]any{
			"role":  "ROLE_USER",
			"parts": []map[string]any{{"text": "Run with inline push webhook"}},
		},
		"configuration": map[string]any{
			"taskPushNotificationConfig": map[string]any{
				"id":    "inline-hook-1",
				"url":   hookSrv.URL + "/callback",
				"token": "verify-token-xyz",
				"authentication": map[string]any{
					"scheme":      "Bearer",
					"credentials": "webhook-secret-123",
				},
			},
		},
	}
	b, _ := json.Marshal(sendBody)
	req := httptest.NewRequest(http.MethodPost, "/v1/message:send", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+a2aKey)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var sendResp A2AStreamEvent
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &sendResp))
	require.NotNil(t, sendResp.Task)
	require.Equal(t, A2AStateCompleted, sendResp.Task.Status.State)
	taskID := sendResp.Task.ID

	// Wait for async webhook retries & final COMPLETED notification.
	require.Eventually(t, func() bool {
		hookMu.Lock()
		defer hookMu.Unlock()
		for _, h := range hooks {
			if h.Payload.Task != nil && h.Payload.Task.ID == taskID && h.Payload.Task.Status.State == A2AStateCompleted {
				return true
			}
		}
		return false
	}, 3*time.Second, 20*time.Millisecond)

	hookMu.Lock()
	require.GreaterOrEqual(t, len(hooks), 1)
	for _, h := range hooks {
		require.Equal(t, "verify-token-xyz", h.Token)
		require.Equal(t, "Bearer webhook-secret-123", h.Auth)
	}
	hookMu.Unlock()
	require.GreaterOrEqual(t, attempts.Load(), int32(2), "first 500 failure must have been retried")

	// Verify push config persisted on disk across A2AStateStore reload.
	reloaded := NewA2AStateStore(statePath)
	gotCfg, taskOK, cfgOK := reloaded.GetPushConfig(taskID, "inline-hook-1")
	require.True(t, taskOK && cfgOK)
	require.Equal(t, hookSrv.URL+"/callback", gotCfg.URL)
	require.Equal(t, "Bearer", gotCfg.Authentication.Scheme)

	// Verify per-task maxPushConfigsPerTask cap (8) is enforced.
	for i := 2; i <= maxPushConfigsPerTask; i++ {
		_, putErr := srv.state.PutPushConfig(&TaskPushNotificationConfig{
			ID:     fmt.Sprintf("extra-%d", i),
			TaskID: taskID,
			URL:    hookSrv.URL + "/extra",
		})
		require.NoError(t, putErr)
	}
	_, capErr := srv.state.PutPushConfig(&TaskPushNotificationConfig{
		ID:     "overflow-9",
		TaskID: taskID,
		URL:    hookSrv.URL + "/overflow",
	})
	require.Error(t, capErr)
}

// controlledMockOpenCode lets tests deterministically drive OpenCode SSE events,
// permission prompts, replies, and inspect open /api/event connection count.
type controlledMockOpenCode struct {
	mu               sync.Mutex
	expectedBasic    string
	sessionSeq       int
	activeSSE        atomic.Int32
	totalSSEOpens    atomic.Int32
	failSSE          atomic.Bool
	subscribers      map[chan OCEvent]struct{}
	promptHandler    func(sessID, text string)
	permReplies      []map[string]string
	interruptedIDs   []string
	generateResponse string
	server           *httptest.Server
}

func newControlledMockOpenCode(t *testing.T, password string) *controlledMockOpenCode {
	t.Helper()
	m := &controlledMockOpenCode{
		expectedBasic: "Basic " + base64.StdEncoding.EncodeToString([]byte("opencode:"+password)),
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
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("POST /api/session", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		m.sessionSeq++
		id := fmt.Sprintf("ses_ctrl_%03d", m.sessionSeq)
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": id}})
	})
	mux.HandleFunc("POST /api/session/{id}/prompt", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		sessID := r.PathValue("id")
		var body struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": "msg_u"}})
		m.mu.Lock()
		h := m.promptHandler
		m.mu.Unlock()
		if h != nil {
			go h(sessID, body.Text)
		}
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
				{"id": "m_idle", "type": "idle", "outcome": "succeeded"},
				{"id": "m_asst", "type": "assistant", "content": []map[string]any{{"type": "text", "text": "Fallback reply"}}},
			},
		})
	})
	mux.HandleFunc("POST /api/session/{id}/interrupt", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		m.interruptedIDs = append(m.interruptedIDs, r.PathValue("id"))
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]bool{"interrupted": true})
	})
	mux.HandleFunc("POST /api/session/{id}/permission/{req_id}/reply", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		var body struct {
			Decision string `json:"decision"`
			Message  string `json:"message"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		m.permReplies = append(m.permReplies, map[string]string{
			"session_id": r.PathValue("id"),
			"request_id": r.PathValue("req_id"),
			"decision":   body.Decision,
			"message":    body.Message,
		})
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/session/{id}/generate", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		resp := m.generateResponse
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]string{"text": resp}})
	})
	mux.HandleFunc("GET /api/event", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		if m.failSSE.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		m.totalSSEOpens.Add(1)
		m.activeSSE.Add(1)
		sub := make(chan OCEvent, 64)
		m.mu.Lock()
		m.subscribers[sub] = struct{}{}
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			delete(m.subscribers, sub)
			m.mu.Unlock()
			m.activeSSE.Add(-1)
		}()

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "data: {\"type\":\"server.connected\",\"data\":{}}\n\n")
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

func (m *controlledMockOpenCode) emit(evType string, data any) {
	raw, _ := json.Marshal(data)
	ev := OCEvent{Type: evType, Data: raw}
	m.mu.Lock()
	defer m.mu.Unlock()
	for ch := range m.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
}

func TestA2ASharedEventHubAndRealtimeSubscribeCatchUp(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	dataRoot := filepath.Join(tmpDir, "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "workspace"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "sessions"), 0o755))

	a2aKey := "lfag_live_hub_test_key"
	ocPass := "hub-pw"
	mockOC := newControlledMockOpenCode(t, ocPass)

	// Gate controls multi-chunk emission for our target async task.
	part1Sent := make(chan struct{})
	sendPart2 := make(chan struct{})
	var targetSessMu sync.Mutex
	targetSessions := map[string]chan struct{}{}

	mockOC.promptHandler = func(sessID, text string) {
		if text == "stream-gated" {
			mockOC.emit("session.text.delta", map[string]any{"sessionID": sessID, "delta": "Part1-"})
			close(part1Sent)
			<-sendPart2
			mockOC.emit("session.text.delta", map[string]any{"sessionID": sessID, "delta": "Part2-"})
			mockOC.emit("session.text.delta", map[string]any{"sessionID": sessID, "delta": "Done!"})
			mockOC.emit("session.execution.succeeded", map[string]any{"sessionID": sessID})
			return
		}
		// Parallel sibling tasks wait on gate too so all 3 tasks run simultaneously on ONE SSE connection.
		ch := make(chan struct{})
		targetSessMu.Lock()
		targetSessions[sessID] = ch
		targetSessMu.Unlock()
		<-sendPart2
		mockOC.emit("session.text.delta", map[string]any{"sessionID": sessID, "delta": "Reply:" + text})
		mockOC.emit("session.execution.succeeded", map[string]any{"sessionID": sessID})
		close(ch)
	}

	shimCfgPath := filepath.Join(tmpDir, "shim.json")
	cfg := agentspec.ShimConfig{
		AgentID:             "agt_hub_test",
		ProjectID:           "01900000-0000-7000-8000-000000000001",
		Slug:                "hub-agent",
		Name:                "Hub Agent",
		HarnessType:         "opencode",
		A2AEnabled:          true,
		CardVisibility:      "public",
		WorkspaceMode:       "shared",
		A2AWorkspaceMode:    "per_session",
		DefaultWorkspaceDir: filepath.Join(dataRoot, "workspace"),
		SessionsRootDir:     filepath.Join(dataRoot, "sessions"),
		DataRootDir:         dataRoot,
		APIKeys: []agentspec.ShimKeyEntry{
			{ID: "k1", Name: "a2a", KeyPrefix: "lfag_live_hub_", SHA256Hex: sha256Hex(a2aKey), Scopes: []string{agenttoken.ScopeA2AInvoke}},
		},
	}
	raw, _ := json.Marshal(cfg)
	require.NoError(t, os.WriteFile(shimCfgPath, raw, 0o600))
	reloader, err := NewConfigReloader(shimCfgPath, nil)
	require.NoError(t, err)

	srv := NewServer(ServerOptions{
		Config:            reloader,
		OpenCode:          NewOpenCodeClient(mockOC.server.URL, "opencode", ocPass),
		StatePath:         filepath.Join(dataRoot, ".leaflow", "a2a_state.json"),
		EventHubIdleGrace: 60 * time.Millisecond,
	})
	defer srv.Close()

	live := httptest.NewServer(srv.Routes())
	defer live.Close()

	startAsync := func(ctxID, text string) string {
		body, _ := json.Marshal(map[string]any{
			"message":       map[string]any{"role": "ROLE_USER", "contextId": ctxID, "parts": []map[string]any{{"text": text}}},
			"configuration": map[string]any{"returnImmediately": true},
		})
		req, _ := http.NewRequest(http.MethodPost, live.URL+"/v1/message:send", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+a2aKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var out A2AStreamEvent
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		require.NotNil(t, out.Task)
		return out.Task.ID
	}

	// Launch 3 concurrent async tasks on 3 distinct contexts.
	taskMain := startAsync("ctx-main", "stream-gated")
	taskSib1 := startAsync("ctx-sib-1", "sib1")
	taskSib2 := startAsync("ctx-sib-2", "sib2")

	// Wait until Part1- has been streamed into taskMain.
	<-part1Sent
	require.Eventually(t, func() bool {
		r := srv.runtime.GetRunner(taskMain)
		if r == nil {
			return false
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.accumulated.String() == "Part1-"
	}, 2*time.Second, 10*time.Millisecond)

	// CRITICAL PERFORMANCE ASSERTION: All 3 concurrent tasks share ONE OpenCode /api/event SSE stream!
	require.Equal(t, int32(1), mockOC.activeSSE.Load(), "all concurrent tasks must share a single OpenCode SSE connection")
	require.Equal(t, int32(1), mockOC.totalSSEOpens.Load(), "OpenCode /api/event must only be opened once")

	// Late SubscribeToTask joins AFTER Part1- arrived and must get catch-up Part1- + live Part2-Done!
	subReq, _ := http.NewRequest(http.MethodPost, live.URL+"/v1/tasks/"+taskMain+":subscribe", nil)
	subReq.Header.Set("Authorization", "Bearer "+a2aKey)
	subResp, err := http.DefaultClient.Do(subReq)
	require.NoError(t, err)
	defer subResp.Body.Close()
	require.Equal(t, http.StatusOK, subResp.StatusCode)

	type subResult struct {
		chunks    []string
		finalSt   string
		sawInit   bool
		sawAppend bool
	}
	subDone := make(chan subResult, 1)
	go func() {
		var res subResult
		sc := bufio.NewScanner(subResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var ev A2AStreamEvent
			if json.Unmarshal([]byte(strings.TrimSpace(line[5:])), &ev) != nil {
				continue
			}
			if ev.Task != nil {
				res.sawInit = true
			}
			if ev.ArtifactUpdate != nil && len(ev.ArtifactUpdate.Artifact.Parts) > 0 {
				if ev.ArtifactUpdate.Append {
					res.sawAppend = true
				}
				if txt := ev.ArtifactUpdate.Artifact.Parts[0].TextValue(); txt != "" {
					res.chunks = append(res.chunks, txt)
				}
			}
			if ev.StatusUpdate != nil {
				res.finalSt = ev.StatusUpdate.Status.State
			}
		}
		subDone <- res
	}()

	// Let subscriber receive initial snapshot + catchup, then release Part2- & Done!.
	time.Sleep(40 * time.Millisecond)
	close(sendPart2)

	res := <-subDone
	require.True(t, res.sawInit, "SubscribeToTask must emit initial Task snapshot")
	require.True(t, res.sawAppend, "SubscribeToTask must receive live appended delta chunks")
	require.Equal(t, "Part1-Part2-Done!", strings.Join(res.chunks, ""))
	require.Equal(t, A2AStateCompleted, res.finalSt)

	// Sibling tasks also completed cleanly on the shared hub.
	for _, tid := range []string{taskSib1, taskSib2} {
		require.Eventually(t, func() bool {
			tk, ok := srv.state.GetTask(tid)
			return ok && tk.Status.State == A2AStateCompleted
		}, 2*time.Second, 15*time.Millisecond)
	}

	// After idleGrace elapses with 0 active tasks, OpenCodeEventHub closes the idle SSE socket!
	require.Eventually(t, func() bool {
		return mockOC.activeSSE.Load() == 0
	}, 2*time.Second, 20*time.Millisecond, "idle event hub must release loopback SSE connection")

	// Also verify graceful WaitSession fallback when OpenCode /api/event returns 503.
	mockOC.failSSE.Store(true)
	body, _ := json.Marshal(map[string]any{
		"message": map[string]any{"role": "ROLE_USER", "parts": []map[string]any{{"text": "fallback test"}}},
	})
	fbReq, _ := http.NewRequest(http.MethodPost, live.URL+"/v1/message:send", bytes.NewReader(body))
	fbReq.Header.Set("Authorization", "Bearer "+a2aKey)
	fbReq.Header.Set("Content-Type", "application/json")
	fbResp, err := http.DefaultClient.Do(fbReq)
	require.NoError(t, err)
	defer fbResp.Body.Close()
	require.Equal(t, http.StatusOK, fbResp.StatusCode)
	var fbOut A2AStreamEvent
	require.NoError(t, json.NewDecoder(fbResp.Body).Decode(&fbOut))
	require.Equal(t, A2AStateCompleted, fbOut.Task.Status.State)
	require.Equal(t, "Fallback reply", fbOut.Task.Artifacts[0].Parts[0].TextValue())
}

func TestA2AInputRequiredAutoReviewPauseResumeExternalAndCancel(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	dataRoot := filepath.Join(tmpDir, "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "workspace"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "sessions"), 0o755))

	a2aKey := "lfag_live_inputreq_key"
	ocPass := "inputreq-pw"
	mockOC := newControlledMockOpenCode(t, ocPass)

	// Capture webhook notifications for INPUT_REQUIRED -> WORKING -> COMPLETED / CANCELED.
	var hookMu sync.Mutex
	var hookStates []string
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev A2AStreamEvent
		if json.NewDecoder(r.Body).Decode(&ev) == nil && ev.Task != nil {
			hookMu.Lock()
			hookStates = append(hookStates, ev.Task.Status.State)
			hookMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	shimCfgPath := filepath.Join(tmpDir, "shim.json")
	autoReviewOn := true
	cfg := agentspec.ShimConfig{
		AgentID:               "agt_supervised",
		ProjectID:             "01900000-0000-7000-8000-000000000001",
		Slug:                  "supervised-agent",
		Name:                  "Supervised Agent",
		HarnessType:           "opencode",
		PermissionsMode:       "supervised",
		AutoReviewPermissions: &autoReviewOn,
		A2AEnabled:            true,
		CardVisibility:        "public",
		WorkspaceMode:         "shared",
		A2AWorkspaceMode:      "per_session",
		DefaultWorkspaceDir:   filepath.Join(dataRoot, "workspace"),
		SessionsRootDir:       filepath.Join(dataRoot, "sessions"),
		DataRootDir:           dataRoot,
		APIKeys: []agentspec.ShimKeyEntry{
			{ID: "k1", Name: "a2a", KeyPrefix: "lfag_live_inpu", SHA256Hex: sha256Hex(a2aKey), Scopes: []string{agenttoken.ScopeA2AInvoke}},
		},
	}
	raw, _ := json.Marshal(cfg)
	require.NoError(t, os.WriteFile(shimCfgPath, raw, 0o600))
	reloader, err := NewConfigReloader(shimCfgPath, nil)
	require.NoError(t, err)

	srv := NewServer(ServerOptions{
		Config:            reloader,
		OpenCode:          NewOpenCodeClient(mockOC.server.URL, "opencode", ocPass),
		StatePath:         filepath.Join(dataRoot, ".leaflow", "a2a_state.json"),
		EventHubIdleGrace: 50 * time.Millisecond,
		PushOptions: &PushDispatcherOptions{
			AllowInsecureLocal: true,
			RetryBackoffs:      []time.Duration{10 * time.Millisecond},
		},
	})
	defer srv.Close()

	// Start AutoReviewer watcher loop bound to test context.
	revCtx, revCancel := context.WithCancel(context.Background())
	defer revCancel()
	go srv.Reviewer().Run(revCtx)

	live := httptest.NewServer(srv.Routes())
	defer live.Close()

	// Wait for AutoReviewer to connect to /api/event.
	require.Eventually(t, func() bool {
		return mockOC.activeSSE.Load() >= 1
	}, 2*time.Second, 15*time.Millisecond)

	// Drive prompt behavior: emit high-risk shell permission.asked (escalated by guardrail).
	permSeq := atomic.Int32{}
	mockOC.promptHandler = func(sessID, text string) {
		n := permSeq.Add(1)
		reqID := fmt.Sprintf("perm_%d", n)
		mockOC.emit("session.text.delta", map[string]any{"sessionID": sessID, "delta": "Checking... "})
		mockOC.emit("permission.asked", OCPermissionRequest{
			ID:        reqID,
			SessionID: sessID,
			Action:    "shell",
			Resources: []string{"git push --force origin main"},
			Metadata:  map[string]any{"command": "git push --force origin main"},
		})
	}

	postSend := func(payload map[string]any) (int, []byte) {
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, live.URL+"/v1/message:send", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+a2aKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	// -----------------------------------------------------------------------
	// Scenario A: Escalated permission -> sync SendMessage returns INPUT_REQUIRED
	// -> ambiguous reply rejected fail-closed -> valid resume completes task!
	// -----------------------------------------------------------------------
	code, body := postSend(map[string]any{
		"message": map[string]any{"role": "ROLE_USER", "parts": []map[string]any{{"text": "Force push branch"}}},
		"configuration": map[string]any{
			"taskPushNotificationConfig": map[string]any{
				"id":  "hook-sup",
				"url": hookSrv.URL + "/hook",
			},
		},
	})
	require.Equal(t, http.StatusOK, code, string(body))

	var pausedResp A2AStreamEvent
	require.NoError(t, json.Unmarshal(body, &pausedResp))
	require.NotNil(t, pausedResp.Task)
	require.Equal(t, A2AStateInputRequired, pausedResp.Task.Status.State)
	require.NotNil(t, pausedResp.Task.Status.Message)
	require.Len(t, pausedResp.Task.Status.Message.Parts, 2)
	require.Contains(t, pausedResp.Task.Status.Message.Parts[0].TextValue(), "git push --force")
	dataPart := pausedResp.Task.Status.Message.Parts[1].Data.(map[string]any)
	require.Equal(t, "permission_request", dataPart["type"])
	reqID := dataPart["request_id"].(string)
	sessID := dataPart["session_id"].(string)
	require.Equal(t, reqID, pausedResp.Task.Metadata["pending_permission_id"])
	taskID := pausedResp.Task.ID

	// Webhook must have received INPUT_REQUIRED.
	require.Eventually(t, func() bool {
		hookMu.Lock()
		defer hookMu.Unlock()
		for _, s := range hookStates {
			if s == A2AStateInputRequired {
				return true
			}
		}
		return false
	}, 2*time.Second, 15*time.Millisecond)

	// Fail-closed: ambiguous text or negated phrase or wrong request_id MUST be rejected!
	for _, badParts := range [][]map[string]any{
		{{"text": "what does this command do?"}},
		{{"text": "yes, actually don't run it"}},
		{{"data": map[string]any{"decision": "once", "request_id": "perm_wrong"}}},
	} {
		badCode, badBody := postSend(map[string]any{
			"message": map[string]any{"role": "ROLE_USER", "taskId": taskID, "parts": badParts},
		})
		require.Equal(t, http.StatusBadRequest, badCode, string(badBody))
	}
	// Task must still be safely paused in INPUT_REQUIRED.
	stillPaused, ok := srv.state.GetTask(taskID)
	require.True(t, ok)
	require.Equal(t, A2AStateInputRequired, stillPaused.Status.State)

	// Trigger post-approval OpenCode completion shortly after ReplyPermission arrives.
	go func() {
		require.Eventually(t, func() bool {
			mockOC.mu.Lock()
			defer mockOC.mu.Unlock()
			return len(mockOC.permReplies) >= 1
		}, 2*time.Second, 10*time.Millisecond)
		mockOC.emit("session.text.delta", map[string]any{"sessionID": sessID, "delta": "Pushed!"})
		mockOC.emit("session.execution.succeeded", map[string]any{"sessionID": sessID})
	}()

	// Resume via streaming SendStreamingMessage with same taskId + natural phrase ("yes, go ahead")!
	streamPayload, _ := json.Marshal(map[string]any{
		"message": map[string]any{
			"role":   "ROLE_USER",
			"taskId": taskID,
			"parts":  []map[string]any{{"text": "yes, go ahead"}},
		},
	})
	sReq, _ := http.NewRequest(http.MethodPost, live.URL+"/v1/message:stream", bytes.NewReader(streamPayload))
	sReq.Header.Set("Authorization", "Bearer "+a2aKey)
	sReq.Header.Set("Content-Type", "application/json")
	sResp, err := http.DefaultClient.Do(sReq)
	require.NoError(t, err)
	defer sResp.Body.Close()
	require.Equal(t, http.StatusOK, sResp.StatusCode)

	var resumedChunks []string
	var finalState string
	sc := bufio.NewScanner(sResp.Body)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var ev A2AStreamEvent
		require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(line[5:])), &ev))
		if ev.ArtifactUpdate != nil && len(ev.ArtifactUpdate.Artifact.Parts) > 0 {
			if txt := ev.ArtifactUpdate.Artifact.Parts[0].TextValue(); txt != "" {
				resumedChunks = append(resumedChunks, txt)
			}
		}
		if ev.StatusUpdate != nil {
			finalState = ev.StatusUpdate.Status.State
		}
	}
	require.Equal(t, "Pushed!", strings.Join(resumedChunks, ""))
	require.Equal(t, A2AStateCompleted, finalState)

	mockOC.mu.Lock()
	require.Len(t, mockOC.permReplies, 1)
	require.Equal(t, "once", mockOC.permReplies[0]["decision"])
	require.Equal(t, reqID, mockOC.permReplies[0]["request_id"])
	mockOC.mu.Unlock()

	finalTask, ok := srv.state.GetTask(taskID)
	require.True(t, ok)
	require.Equal(t, A2AStateCompleted, finalTask.Status.State)
	require.Equal(t, "Checking... Pushed!", finalTask.Artifacts[0].Parts[0].TextValue())
	require.NotContains(t, finalTask.Metadata, "pending_permission_id")

	// -----------------------------------------------------------------------
	// Scenario B: External UI approval (`permission.replied` with empty sessionID)
	// automatically resumes INPUT_REQUIRED -> WORKING -> COMPLETED!
	// -----------------------------------------------------------------------
	code2, body2 := postSend(map[string]any{
		"message": map[string]any{"role": "ROLE_USER", "parts": []map[string]any{{"text": "External UI approve test"}}},
	})
	require.Equal(t, http.StatusOK, code2)
	var paused2 A2AStreamEvent
	require.NoError(t, json.Unmarshal(body2, &paused2))
	require.Equal(t, A2AStateInputRequired, paused2.Task.Status.State)
	reqID2 := paused2.Task.Metadata["pending_permission_id"].(string)
	sessID2 := paused2.Task.Metadata["session_id"].(string)

	// Emit permission.replied WITHOUT sessionID (tests O(1) byPermReq fallback!).
	mockOC.emit("permission.replied", map[string]any{"requestID": reqID2, "decision": "once"})
	require.Eventually(t, func() bool {
		tk, ok := srv.state.GetTask(paused2.Task.ID)
		return ok && tk.Status.State == A2AStateWorking
	}, 2*time.Second, 15*time.Millisecond)

	mockOC.emit("session.text.delta", map[string]any{"sessionID": sessID2, "delta": "Approved in Console!"})
	mockOC.emit("session.execution.succeeded", map[string]any{"sessionID": sessID2})
	require.Eventually(t, func() bool {
		tk, ok := srv.state.GetTask(paused2.Task.ID)
		return ok && tk.Status.State == A2AStateCompleted
	}, 2*time.Second, 15*time.Millisecond)

	// -----------------------------------------------------------------------
	// Scenario C: CancelTask while INPUT_REQUIRED rejects pending permission + interrupts OpenCode!
	// -----------------------------------------------------------------------
	code3, body3 := postSend(map[string]any{
		"message": map[string]any{"role": "ROLE_USER", "parts": []map[string]any{{"text": "Cancel while paused"}}},
	})
	require.Equal(t, http.StatusOK, code3)
	var paused3 A2AStreamEvent
	require.NoError(t, json.Unmarshal(body3, &paused3))
	require.Equal(t, A2AStateInputRequired, paused3.Task.Status.State)
	reqID3 := paused3.Task.Metadata["pending_permission_id"].(string)
	sessID3 := paused3.Task.Metadata["session_id"].(string)

	cancelReq, _ := http.NewRequest(http.MethodPost, live.URL+"/v1/tasks/"+paused3.Task.ID+":cancel", nil)
	cancelReq.Header.Set("Authorization", "Bearer "+a2aKey)
	cancelResp, err := http.DefaultClient.Do(cancelReq)
	require.NoError(t, err)
	defer cancelResp.Body.Close()
	require.Equal(t, http.StatusOK, cancelResp.StatusCode)

	mockOC.mu.Lock()
	lastReply := mockOC.permReplies[len(mockOC.permReplies)-1]
	require.Equal(t, reqID3, lastReply["request_id"])
	require.Equal(t, "reject", lastReply["decision"])
	require.Contains(t, mockOC.interruptedIDs, sessID3)
	mockOC.mu.Unlock()
}
