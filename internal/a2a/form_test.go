package a2a

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/LeaflowNET/run-agent/internal/auth"
	"github.com/LeaflowNET/run-agent/internal/config"
	"github.com/LeaflowNET/run-agent/internal/opencode"
)

func TestParseFormResumeMessage(t *testing.T) {
	singleConfirmForm := opencode.FormInfo{
		ID:        "frm_shutdown_1",
		SessionID: "ses_1",
		Title:     "Questions",
		Metadata:  map[string]any{"kind": "question"},
		Fields: []opencode.FormField{
			{
				Key:         "q0",
				Type:        "string",
				Title:       "关机确认",
				Description: "确认要关闭电脑吗？",
				Custom:      true,
				Options: []opencode.FormOption{
					{Value: "确认关机", Label: "确认关机", Description: "立即执行关机"},
					{Value: "取消", Label: "取消", Description: "取消本次关机操作"},
				},
			},
		},
	}

	t.Run("select option by 1-based index", func(t *testing.T) {
		parsed, err := parseFormResumeMessage(Message{Parts: []Part{NewTextPart("1")}}, singleConfirmForm)
		require.NoError(t, err)
		require.False(t, parsed.Cancel)
		require.Equal(t, map[string]any{"q0": "确认关机"}, parsed.Answer)
	})

	t.Run("option literally named 取消 selects option instead of cancelling form", func(t *testing.T) {
		parsed, err := parseFormResumeMessage(Message{Parts: []Part{NewTextPart("取消")}}, singleConfirmForm)
		require.NoError(t, err)
		require.False(t, parsed.Cancel)
		require.Equal(t, map[string]any{"q0": "取消"}, parsed.Answer)
	})

	t.Run("free-form custom text accepted", func(t *testing.T) {
		parsed, err := parseFormResumeMessage(Message{Parts: []Part{NewTextPart("不关机了，只重启 nginx")}}, singleConfirmForm)
		require.NoError(t, err)
		require.False(t, parsed.Cancel)
		require.Equal(t, map[string]any{"q0": "不关机了，只重启 nginx"}, parsed.Answer)
	})

	t.Run("plain text cancel/skip goes verbatim to model without hijacking", func(t *testing.T) {
		parsed, err := parseFormResumeMessage(Message{Parts: []Part{NewTextPart("skip")}}, singleConfirmForm)
		require.NoError(t, err)
		require.False(t, parsed.Cancel)
		require.Equal(t, map[string]any{"q0": "skip"}, parsed.Answer)
	})

	t.Run("explicit structured JSON cancel dismisses form", func(t *testing.T) {
		parsed, err := parseFormResumeMessage(Message{
			Parts: []Part{{Data: map[string]any{"form_id": "frm_shutdown_1", "cancel": true, "message": "not now"}}},
		}, singleConfirmForm)
		require.NoError(t, err)
		require.True(t, parsed.Cancel)
		require.Equal(t, "not now", parsed.CancelMessage)
	})

	t.Run("JSON snippet treated as custom answer when not a form envelope", func(t *testing.T) {
		parsed, err := parseFormResumeMessage(Message{Parts: []Part{NewTextPart(`{"host":"localhost","port":8080}`)}}, singleConfirmForm)
		require.NoError(t, err)
		require.False(t, parsed.Cancel)
		require.Equal(t, map[string]any{"q0": `{"host":"localhost","port":8080}`}, parsed.Answer)
	})

	t.Run("structured JSON answers envelope", func(t *testing.T) {
		parsed, err := parseFormResumeMessage(Message{
			Parts: []Part{{Data: map[string]any{"form_id": "frm_shutdown_1", "answers": map[string]any{"q0": "2"}}}},
		}, singleConfirmForm)
		require.NoError(t, err)
		require.False(t, parsed.Cancel)
		require.Equal(t, map[string]any{"q0": "取消"}, parsed.Answer)
	})

	t.Run("closed select rejects invalid custom value", func(t *testing.T) {
		closedForm := singleConfirmForm
		closedForm.Fields = []opencode.FormField{
			{
				Key:      "env",
				Type:     "string",
				Required: true,
				Custom:   false,
				Options: []opencode.FormOption{
					{Value: "staging", Label: "Staging"},
					{Value: "prod", Label: "Production"},
				},
			},
		}
		_, err := parseFormResumeMessage(Message{Parts: []Part{NewTextPart("dev")}}, closedForm)
		require.ErrorIs(t, err, errInvalidFormReply)
	})

	t.Run("multiselect comma separated numbers and Chinese comma", func(t *testing.T) {
		multiForm := opencode.FormInfo{
			ID:        "frm_multi_1",
			SessionID: "ses_1",
			Title:     "Features",
			Fields: []opencode.FormField{
				{
					Key:    "q0",
					Type:   "multiselect",
					Custom: true,
					Options: []opencode.FormOption{
						{Value: "Auth", Label: "Auth"},
						{Value: "Billing", Label: "Billing"},
						{Value: "Search", Label: "Search"},
					},
				},
			},
		}
		parsed, err := parseFormResumeMessage(Message{Parts: []Part{NewTextPart("1，3, CustomMod")}}, multiForm)
		require.NoError(t, err)
		require.Equal(t, map[string]any{"q0": []string{"Auth", "Search", "CustomMod"}}, parsed.Answer)
	})

	t.Run("multi-question line-by-line and keyed answers", func(t *testing.T) {
		multiQ := opencode.FormInfo{
			ID:        "frm_two_q",
			SessionID: "ses_1",
			Title:     "Setup",
			Fields: []opencode.FormField{
				{
					Key:      "q0",
					Type:     "string",
					Title:    "Framework",
					Required: true,
					Custom:   true,
					Options: []opencode.FormOption{
						{Value: "Next.js", Label: "Next.js (Recommended)"},
						{Value: "Vite", Label: "Vite"},
					},
				},
				{
					Key:      "q1",
					Type:     "boolean",
					Title:    "TypeScript",
					Required: true,
				},
			},
		}
		parsed, err := parseFormResumeMessage(Message{Parts: []Part{NewTextPart("1\nyes")}}, multiQ)
		require.NoError(t, err)
		require.Equal(t, map[string]any{"q0": "Next.js", "q1": true}, parsed.Answer)

		parsedKeyed, err := parseFormResumeMessage(Message{Parts: []Part{NewTextPart("q0: Vite\nq1: false")}}, multiQ)
		require.NoError(t, err)
		require.Equal(t, map[string]any{"q0": "Vite", "q1": false}, parsedKeyed.Answer)
	})
}

type mockFormOpenCode struct {
	server *httptest.Server

	mu            sync.Mutex
	sseClients    map[chan string]struct{}
	formReplies   map[string]map[string]any
	formCancels   map[string]string
	interrupted   []string
	nextSessionID int
	mode          string // "question_reply" | "question_cancel" | "question_external"
}

func newMockFormOpenCode(t *testing.T, mode string) *mockFormOpenCode {
	t.Helper()
	m := &mockFormOpenCode{
		sseClients:  make(map[chan string]struct{}),
		formReplies: make(map[string]map[string]any),
		formCancels: make(map[string]string),
		mode:        mode,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/event", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, ok := w.(http.Flusher)
		require.True(t, ok)

		ch := make(chan string, 64)
		m.mu.Lock()
		m.sseClients[ch] = struct{}{}
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			delete(m.sseClients, ch)
			m.mu.Unlock()
		}()

		_, _ = fmt.Fprintf(w, "data: {\"type\":\"server.connected\",\"data\":{}}\n\n")
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case frame := <-ch:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", frame)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		m.mu.Lock()
		m.nextSessionID++
		sid := fmt.Sprintf("ses_form_%d", m.nextSessionID)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": sid}})
	})

	mux.HandleFunc("/api/session/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/session/")
		parts := strings.Split(rest, "/")
		if len(parts) < 2 {
			http.NotFound(w, r)
			return
		}
		sid := parts[0]

		switch {
		case len(parts) == 2 && parts[1] == "prompt" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusAccepted)
			go func() {
				time.Sleep(25 * time.Millisecond)
				m.emit("session.execution.started", map[string]any{"sessionID": sid})
				time.Sleep(15 * time.Millisecond)
				form := opencode.FormInfo{
					ID:        "frm_" + sid,
					SessionID: sid,
					Title:     "Questions",
					Metadata:  map[string]any{"kind": "question"},
					Fields: []opencode.FormField{
						{
							Key:         "q0",
							Type:        "string",
							Title:       "关机确认",
							Description: "你确定要执行关机吗？",
							Custom:      true,
							Options: []opencode.FormOption{
								{Value: "确认执行", Label: "确认执行"},
								{Value: "取消", Label: "取消"},
							},
						},
					},
				}
				m.emit("form.created", map[string]any{"form": form})
			}()

		case len(parts) == 4 && parts[1] == "form" && parts[3] == "reply" && r.Method == http.MethodPost:
			formID := parts[2]
			var body struct {
				Answer map[string]any `json:"answer"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.mu.Lock()
			m.formReplies[formID] = body.Answer
			m.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			go func() {
				m.emit("form.replied", map[string]any{"id": formID, "sessionID": sid, "answer": body.Answer})
				time.Sleep(20 * time.Millisecond)
				reply := fmt.Sprintf("收到你的选择：%v", body.Answer["q0"])
				m.emit("session.text.delta", map[string]any{"sessionID": sid, "delta": reply})
				m.emit("session.text.ended", map[string]any{"sessionID": sid, "text": reply})
				m.emit("session.execution.succeeded", map[string]any{"sessionID": sid})
			}()

		case len(parts) == 3 && parts[1] == "form" && r.Method == http.MethodDelete:
			formID := parts[2]
			msg := r.URL.Query().Get("message")
			m.mu.Lock()
			m.formCancels[formID] = msg
			m.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			go func() {
				m.emit("form.cancelled", map[string]any{"id": formID, "sessionID": sid})
				if msg != "" {
					time.Sleep(20 * time.Millisecond)
					reply := "好的，已跳过该问题。"
					m.emit("session.text.delta", map[string]any{"sessionID": sid, "delta": reply})
					m.emit("session.text.ended", map[string]any{"sessionID": sid, "text": reply})
					m.emit("session.execution.succeeded", map[string]any{"sessionID": sid})
				}
			}()

		case len(parts) == 2 && parts[1] == "interrupt" && r.Method == http.MethodPost:
			m.mu.Lock()
			m.interrupted = append(m.interrupted, sid)
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"interrupted": true})

		default:
			http.NotFound(w, r)
		}
	})

	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockFormOpenCode) emit(evType string, data any) {
	raw, _ := json.Marshal(map[string]any{"type": evType, "data": data})
	m.mu.Lock()
	defer m.mu.Unlock()
	for ch := range m.sseClients {
		select {
		case ch <- string(raw):
		default:
		}
	}
}

func TestA2AFormQuestionPauseAndResume(t *testing.T) {
	tmpDir := t.TempDir()
	dataRoot := filepath.Join(tmpDir, "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "workspace"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "sessions"), 0o755))

	invokeKey := "lfag_live_form_invoke_key_001"
	mockOC := newMockFormOpenCode(t, "question_reply")
	ocClient := opencode.NewClient(mockOC.server.URL, "opencode", "")

	shimCfgPath := filepath.Join(tmpDir, "shim.json")
	cfg := config.ShimConfig{
		AgentID:             "agt_form_test",
		ProjectID:           "01900000-0000-7000-8000-000000000001",
		Slug:                "form-agent",
		Name:                "Form Agent",
		HarnessType:         "opencode",
		A2AEnabled:          true,
		CardVisibility:      "public",
		PermissionsMode:     "supervised",
		WorkspaceMode:       "shared",
		A2AWorkspaceMode:    "per_session",
		DefaultWorkspaceDir: filepath.Join(dataRoot, "workspace"),
		SessionsRootDir:     filepath.Join(dataRoot, "sessions"),
		DataRootDir:         dataRoot,
		APIKeys: []config.ShimKeyEntry{
			{
				ID:        "key-invoke",
				Name:      "invoke",
				KeyPrefix: "lfag_live_form",
				SHA256Hex: sha256Hex(invokeKey),
				Scopes:    []string{auth.ScopeA2AInvoke},
			},
		},
		ConfigGeneration: 1,
	}
	rawCfg, err := json.MarshalIndent(cfg, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(shimCfgPath, rawCfg, 0o600))

	reloader, err := config.NewReloader(shimCfgPath, nil)
	require.NoError(t, err)
	h := NewHandler(HandlerOptions{
		Config:    reloader,
		Auth:      auth.NewAuthenticator(reloader, nil),
		OpenCode:  ocClient,
		StatePath: filepath.Join(dataRoot, ".leaflow", "a2a_state.json"),
	})
	defer h.Close()

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. Send synchronous REST message — must pause and return TASK_STATE_INPUT_REQUIRED with form_request metadata.
	sendReq := func(payload map[string]any) (*http.Response, map[string]any) {
		b, _ := json.Marshal(payload)
		req, rErr := http.NewRequest(http.MethodPost, srv.URL+"/v1/message:send", bytes.NewReader(b))
		require.NoError(t, rErr)
		req.Header.Set("Authorization", "Bearer "+invokeKey)
		req.Header.Set("Content-Type", "application/json")
		resp, doErr := http.DefaultClient.Do(req)
		require.NoError(t, doErr)
		defer resp.Body.Close()
		var decoded map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&decoded)
		return resp, decoded
	}

	resp, body := sendReq(map[string]any{
		"message": map[string]any{
			"role":      "ROLE_USER",
			"contextId": "ctx-shutdown-1",
			"parts":     []map[string]any{{"text": "你帮我把电脑关机"}},
		},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	taskObj := body["task"].(map[string]any)
	taskID := taskObj["id"].(string)
	statusObj := taskObj["status"].(map[string]any)
	require.Equal(t, StateInputRequired, statusObj["state"])
	meta := taskObj["metadata"].(map[string]any)
	require.Equal(t, "form", meta["pending_input_type"])
	require.Equal(t, "frm_ses_form_1", meta["pending_form_id"])

	// 2. Sending a new message on the SAME context without taskId must fail fast with 409 Conflict.
	resp409, _ := sendReq(map[string]any{
		"message": map[string]any{
			"role":      "ROLE_USER",
			"contextId": "ctx-shutdown-1",
			"parts":     []map[string]any{{"text": "another prompt"}},
		},
	})
	require.Equal(t, http.StatusConflict, resp409.StatusCode)

	// 3. Regular a2a:invoke caller CAN answer the form (no agent:admin required!) by picking option "2" ("取消").
	respResume, bodyResume := sendReq(map[string]any{
		"message": map[string]any{
			"role":      "ROLE_USER",
			"taskId":    taskID,
			"contextId": "ctx-shutdown-1",
			"parts":     []map[string]any{{"text": "2"}},
		},
	})
	require.Equal(t, http.StatusOK, respResume.StatusCode)
	doneTask := bodyResume["task"].(map[string]any)
	require.Equal(t, StateCompleted, doneTask["status"].(map[string]any)["state"])
	artifacts := doneTask["artifacts"].([]any)
	require.NotEmpty(t, artifacts)
	replyText := artifacts[0].(map[string]any)["parts"].([]any)[0].(map[string]any)["text"].(string)
	require.Contains(t, replyText, "收到你的选择：取消")

	mockOC.mu.Lock()
	require.Equal(t, map[string]any{"q0": "取消"}, mockOC.formReplies["frm_ses_form_1"])
	mockOC.mu.Unlock()

	// 4. Test dismissing a form via explicit structured JSON {"cancel": true} -> calls DELETE /form/{id}?message=... and completes politely.
	resp2, body2 := sendReq(map[string]any{
		"message": map[string]any{
			"role":      "ROLE_USER",
			"contextId": "ctx-shutdown-2",
			"parts":     []map[string]any{{"text": "再问我一次"}},
		},
	})
	require.Equal(t, http.StatusOK, resp2.StatusCode)
	taskID2 := body2["task"].(map[string]any)["id"].(string)
	require.Equal(t, StateInputRequired, body2["task"].(map[string]any)["status"].(map[string]any)["state"])

	respCancelForm, bodyCancelForm := sendReq(map[string]any{
		"message": map[string]any{
			"role":      "ROLE_USER",
			"taskId":    taskID2,
			"contextId": "ctx-shutdown-2",
			"parts":     []map[string]any{{"data": map[string]any{"cancel": true, "message": "skip for now"}}},
		},
	})
	require.Equal(t, http.StatusOK, respCancelForm.StatusCode)
	require.Equal(t, StateCompleted, bodyCancelForm["task"].(map[string]any)["status"].(map[string]any)["state"])
	mockOC.mu.Lock()
	require.NotEmpty(t, mockOC.formCancels["frm_ses_form_2"])
	mockOC.mu.Unlock()

	// 5. Test task :cancel while paused on form -> cancels OpenCode form + interrupts session + clears context pause.
	resp3, body3 := sendReq(map[string]any{
		"message": map[string]any{
			"role":      "ROLE_USER",
			"contextId": "ctx-shutdown-3",
			"parts":     []map[string]any{{"text": "取消整个任务测试"}},
		},
	})
	require.Equal(t, http.StatusOK, resp3.StatusCode)
	taskID3 := body3["task"].(map[string]any)["id"].(string)
	require.Equal(t, StateInputRequired, body3["task"].(map[string]any)["status"].(map[string]any)["state"])

	cReq, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks/"+taskID3+":cancel", nil)
	require.NoError(t, err)
	cReq.Header.Set("Authorization", "Bearer "+invokeKey)
	cResp, err := http.DefaultClient.Do(cReq)
	require.NoError(t, err)
	defer cResp.Body.Close()
	require.Equal(t, http.StatusOK, cResp.StatusCode)
	var canceledTask Task
	require.NoError(t, json.NewDecoder(cResp.Body).Decode(&canceledTask))
	require.Equal(t, StateCanceled, canceledTask.Status.State)

	mockOC.mu.Lock()
	_, formCanceled := mockOC.formCancels["frm_ses_form_3"]
	require.True(t, formCanceled, "expected OpenCode CancelForm to be called on task cancel")
	require.Contains(t, mockOC.interrupted, "ses_form_3")
	mockOC.mu.Unlock()

	// 6. Real official `a2a` CLI end-to-end streaming pause + resume on form question.
	if a2aBin, lookErr := exec.LookPath("a2a"); lookErr == nil {
		runA2A := func(args ...string) (string, error) {
			cmd := exec.Command(a2aBin, args...)
			cmd.Env = append(os.Environ(), "HOME="+tmpDir)
			out, runErr := cmd.CombinedOutput()
			return string(out), runErr
		}
		out, cliErr := runA2A("send", "-a", srv.URL, "--auth", "Bearer "+invokeKey, "--stream", "你帮我把电脑关机")
		require.NoError(t, cliErr, out)
		require.Contains(t, out, "input-required")
		require.Contains(t, out, "确认执行")

		var cliTaskID string
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "Task:") {
				cliTaskID = strings.TrimSpace(strings.TrimPrefix(line, "Task:"))
				break
			}
		}
		require.NotEmpty(t, cliTaskID, "output: %s", out)

		out2, cliErr2 := runA2A("send", "-a", srv.URL, "--auth", "Bearer "+invokeKey, "--task-id", cliTaskID, "--stream", "1")
		require.NoError(t, cliErr2, out2)
		require.Contains(t, out2, "收到你的选择：确认执行")
		require.Contains(t, out2, "completed")
	}
}
