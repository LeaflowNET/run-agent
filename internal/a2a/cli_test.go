package a2a

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/LeaflowNET/run-agent/internal/auth"
	"github.com/LeaflowNET/run-agent/internal/config"
	"github.com/LeaflowNET/run-agent/internal/opencode"
)

// TestA2ACLICompatibility exercises the real official `a2a` CLI binary (github.com/a2aproject/a2a-cli)
// against an in-process a2a.Handler whenever `a2a` is available on PATH.
func TestA2ACLICompatibility(t *testing.T) {
	a2aBin, err := exec.LookPath("a2a")
	if err != nil {
		t.Skip("a2a CLI not installed on PATH; skipping real CLI interoperability test")
	}

	tmpDir := t.TempDir()
	dataRoot := filepath.Join(tmpDir, "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "workspace"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dataRoot, "sessions"), 0o755))

	a2aKeyPlain := "lfag_live_a2acli_interop_test_key_001"
	ocPassword := "interop-pw"
	mockOC := newSimpleMockOpenCode(t, ocPassword)
	ocClient := opencode.NewClient(mockOC.server.URL, "opencode", ocPassword)

	shimCfgPath := filepath.Join(tmpDir, "shim.json")
	cfg := config.ShimConfig{
		AgentID:             "agt_01a2acliinterop",
		ProjectID:           "01900000-0000-7000-8000-000000000001",
		Slug:                "interop-agent",
		Name:                "Interop Agent",
		Description:         "Leaflow Managed Agent A2A v1.0 interop test",
		HarnessType:         "opencode",
		A2AEnabled:          true,
		CardVisibility:      "public",
		WorkspaceMode:       "shared",
		A2AWorkspaceMode:    "per_session",
		DefaultWorkspaceDir: filepath.Join(dataRoot, "workspace"),
		SessionsRootDir:     filepath.Join(dataRoot, "sessions"),
		DataRootDir:         dataRoot,
		A2ASkills: []config.A2ASkill{
			{ID: "coding", Name: "Coding", Description: "Autonomous coding agent", Tags: []string{"code", "ops"}},
		},
		OAuthIssuer: "https://run.leaflow.cloud",
		APIKeys: []config.ShimKeyEntry{
			{
				ID:        "key-1",
				Name:      "a2a-cli",
				KeyPrefix: "lfag_live_a2ac",
				SHA256Hex: sha256Hex(a2aKeyPlain),
				Scopes:    []string{auth.ScopeA2AInvoke},
			},
		},
		ConfigGeneration: 1,
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(shimCfgPath, raw, 0o600))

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
	live := httptest.NewServer(mux)
	defer live.Close()

	runA2A := func(args ...string) (string, error) {
		cmd := exec.Command(a2aBin, args...)
		cmd.Env = append(os.Environ(), "HOME="+tmpDir)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	// 1. Public AgentCard discovery without auth.
	out, err := runA2A("card", "get", live.URL)
	require.NoError(t, err, out)
	require.Contains(t, out, "Interop Agent")
	require.Contains(t, out, "JSONRPC (A2A v1.0)")
	require.Contains(t, out, "HTTP+JSON (A2A v1.0)")
	require.Contains(t, out, "Streaming:")

	// 2. Extended AgentCard with --auth and --svc-param X-API-Key.
	out, err = runA2A("card", "get", live.URL, "--extended", "--auth", "Bearer "+a2aKeyPlain)
	require.NoError(t, err, out)
	require.Contains(t, out, "coding")

	out, err = runA2A("card", "get", live.URL, "--extended", "--svc-param", "X-API-Key="+a2aKeyPlain)
	require.NoError(t, err, out)
	require.Contains(t, out, "coding")

	// 3. Unauthenticated send must fail with structured A2A UNAUTHENTICATED code.
	out, err = runA2A("send", "-a", live.URL, "-o", "json", "unauthenticated test")
	require.Error(t, err, "expected unauthenticated call to fail, got: %s", out)
	require.Contains(t, out, "UNAUTHENTICATED")

	// 4. Synchronous send via JSON-RPC (--auth Bearer) + file part + data part.
	sampleFile := filepath.Join(tmpDir, "notes.txt")
	require.NoError(t, os.WriteFile(sampleFile, []byte("hello attachment"), 0o600))
	out, err = runA2A("send", "-a", live.URL, "--transport", "jsonrpc", "--auth", "Bearer "+a2aKeyPlain,
		"--file-part", sampleFile, "--data-part", `{"priority":"high"}`, "Hello via JSONRPC")
	require.NoError(t, err, out)
	require.Contains(t, out, "Hello from OpenCode!")

	// 5. Synchronous send via HTTP+JSON REST using X-API-Key.
	out, err = runA2A("send", "-a", live.URL, "--transport", "rest", "--svc-param", "X-API-Key="+a2aKeyPlain, "Hello via REST")
	require.NoError(t, err, out)
	require.Contains(t, out, "Hello from OpenCode!")

	// 6. Bazel credential helper integration.
	helperPath := filepath.Join(tmpDir, "leaflow-cred-helper.sh")
	helperScript := fmt.Sprintf("#!/bin/sh\ncat >/dev/null\nprintf '{\"headers\":{\"Authorization\":[\"Bearer %s\"]}}\\n'\n", a2aKeyPlain)
	require.NoError(t, os.WriteFile(helperPath, []byte(helperScript), 0o755))
	out, err = runA2A("auth", "get", live.URL, "--credential-helper", helperPath)
	require.NoError(t, err, out)
	require.Contains(t, out, "Authorization")
	out, err = runA2A("send", "-a", live.URL, "--credential-helper", helperPath, "Hello via cred helper")
	require.NoError(t, err, out)
	require.Contains(t, out, "Hello from OpenCode!")

	// 7. Streaming send via JSON-RPC and REST SSE.
	out, err = runA2A("send", "-a", live.URL, "--transport", "jsonrpc", "--stream", "--auth", "Bearer "+a2aKeyPlain, "Stream JSONRPC")
	require.NoError(t, err, out)
	require.Contains(t, out, "Task:")
	require.Contains(t, out, "Context:")
	require.Contains(t, out, "Hello from OpenCode!")

	out, err = runA2A("send", "-a", live.URL, "--transport", "rest", "--stream", "--auth", "Bearer "+a2aKeyPlain, "Stream REST")
	require.NoError(t, err, out)
	require.Contains(t, out, "Task:")
	require.Contains(t, out, "Hello from OpenCode!")

	// 8. Async send + task get --wait + task list + task subscribe.
	out, err = runA2A("send", "-a", live.URL, "--async", "-o", "json", "--auth", "Bearer "+a2aKeyPlain, "Async job")
	require.NoError(t, err, out)
	var asyncResp struct {
		ID        string `json:"id"`
		ContextID string `json:"contextId"`
		Task      *struct {
			ID        string `json:"id"`
			ContextID string `json:"contextId"`
		} `json:"task"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &asyncResp), "raw json: %s", out)
	if asyncResp.Task != nil {
		asyncResp.ID = asyncResp.Task.ID
		asyncResp.ContextID = asyncResp.Task.ContextID
	}
	require.NotEmpty(t, asyncResp.ID)
	require.NotEmpty(t, asyncResp.ContextID)

	out, err = runA2A("task", "get", "-a", live.URL, "--wait", "--poll-interval", "100ms", "--auth", "Bearer "+a2aKeyPlain, asyncResp.ID)
	require.NoError(t, err, out)
	require.Contains(t, out, "Hello from OpenCode!")

	out, err = runA2A("task", "list", "-a", live.URL, "--context", asyncResp.ContextID, "--auth", "Bearer "+a2aKeyPlain)
	require.NoError(t, err, out)
	require.Contains(t, out, asyncResp.ID)

	out, err = runA2A("task", "subscribe", "-a", live.URL, "--auth", "Bearer "+a2aKeyPlain, asyncResp.ID)
	require.NoError(t, err, out)
	require.Contains(t, out, asyncResp.ID)

	// 9. Canceling a completed task must return structured A2A TASK_NOT_CANCELABLE.
	out, err = runA2A("task", "cancel", "-a", live.URL, "-o", "json", "--auth", "Bearer "+a2aKeyPlain, asyncResp.ID)
	require.Error(t, err, out)
	require.Contains(t, out, "TASK_NOT_CANCELABLE")

	// 10. Push notification config full CRUD over BOTH JSON-RPC and REST, plus SSRF rejection.
	for _, transport := range []string{"jsonrpc", "rest"} {
		cfgID := "cfg_" + transport
		out, err = runA2A("task", "push-config", "create", "-a", live.URL, "--transport", transport,
			"--auth", "Bearer "+a2aKeyPlain,
			"--id", cfgID,
			"--url", "https://hooks.example.com/a2a/"+transport,
			"--token", "tok_"+transport,
			"--auth-scheme", "Bearer",
			"--auth-credentials", "cred_"+transport,
			asyncResp.ID)
		require.NoError(t, err, "transport=%s out=%s", transport, out)
		require.Contains(t, out, "https://hooks.example.com/a2a/"+transport)
		// Write-only secret redaction: credentials/token must NOT be echoed back!
		require.NotContains(t, out, "tok_"+transport)
		require.NotContains(t, out, "cred_"+transport)

		out, err = runA2A("task", "push-config", "get", "-a", live.URL, "--transport", transport,
			"--auth", "Bearer "+a2aKeyPlain, asyncResp.ID, cfgID)
		require.NoError(t, err, "transport=%s out=%s", transport, out)
		require.Contains(t, out, cfgID)
		require.NotContains(t, out, "tok_"+transport)
		require.NotContains(t, out, "cred_"+transport)

		out, err = runA2A("task", "push-config", "list", "-a", live.URL, "--transport", transport,
			"-o", "json", "--auth", "Bearer "+a2aKeyPlain, asyncResp.ID)
		require.NoError(t, err, "transport=%s out=%s", transport, out)
		require.Contains(t, out, cfgID)

		out, err = runA2A("task", "push-config", "delete", "-a", live.URL, "--transport", transport,
			"--auth", "Bearer "+a2aKeyPlain, asyncResp.ID, cfgID)
		require.NoError(t, err, "transport=%s out=%s", transport, out)
	}

	out, err = runA2A("task", "push-config", "create", "-a", live.URL, "--auth", "Bearer "+a2aKeyPlain,
		"--url", "http://127.0.0.1:9999/steal", asyncResp.ID)
	require.Error(t, err, "expected SSRF webhook URL to be rejected, got: %s", out)

	// 11. Multi-turn conversation with --context-id reuses OpenCode session.
	mockOC.mu.Lock()
	sessionsBefore := len(mockOC.sessionsCreated)
	mockOC.mu.Unlock()
	out, err = runA2A("send", "-a", live.URL, "--context-id", asyncResp.ContextID, "--auth", "Bearer "+a2aKeyPlain, "Follow-up in same context")
	require.NoError(t, err, out)
	require.Contains(t, out, "Hello from OpenCode!")
	mockOC.mu.Lock()
	require.Equal(t, sessionsBefore, len(mockOC.sessionsCreated))
	mockOC.mu.Unlock()
}
