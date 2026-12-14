package agentshim

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestModelSyncerCanopyDiscoveryProtocolRoutingAndFiltering(t *testing.T) {
	var seenAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v1/models", r.URL.Path)
		seenAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"data": [
				{
					"id": "claude-opus-5-5",
					"display_name": "Claude Opus 5.5",
					"created": 1793013934,
					"context_length": 1000000,
					"max_output_tokens": 128000,
					"input_modalities": ["text", "image", "file"],
					"output_modalities": ["text"],
					"capabilities": {"function_calling": true, "reasoning": {"supported": true}},
					"supported_endpoints": ["/v1/chat/completions", "/v1/responses", "/v1/messages"]
				},
				{
					"id": "gpt-6-astra",
					"display_name": "GPT-6 Astra",
					"created": 1795000000,
					"context_length": 1050000,
					"max_output_tokens": 128000,
					"input_modalities": ["text", "image"],
					"output_modalities": ["text"],
					"capabilities": {"function_calling": true, "reasoning": {"supported": true}},
					"supported_endpoints": ["/v1/chat/completions", "/v1/responses"]
				},
				{
					"id": "deepseek-v4.1-flash",
					"display_name": "DeepSeek V4.1 Flash",
					"created": 1794000000,
					"context_length": 1000000,
					"max_output_tokens": 384000,
					"input_modalities": ["text", "image"],
					"output_modalities": ["text"],
					"capabilities": {"function_calling": true, "reasoning": {"supported": true}},
					"supported_endpoints": ["/v1/chat/completions"]
				},
				{
					"id": "cosyvoice-v3-flash",
					"output_modalities": ["audio"],
					"supported_endpoints": ["/v1/audio/speech"]
				},
				{
					"id": "text-embedding-v4",
					"output_modalities": ["embedding"],
					"supported_endpoints": ["/v1/embeddings"]
				},
				{
					"id": "decision-model",
					"output_modalities": ["text"],
					"capabilities": {"function_calling": null},
					"supported_endpoints": ["/v1/chat/completions", "/v1/decisions"]
				},
				{
					"id": "qwen-plus-character",
					"output_modalities": ["text"],
					"capabilities": {"function_calling": null},
					"supported_endpoints": ["/v1/chat/completions"]
				}
			]
		}`))
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "base", "opencode.json")
	managedPath := filepath.Join(tmpDir, "managed", "opencode.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(basePath), 0o755))

	baseCfg := map[string]any{
		"update": "disable",
		"share":  "disabled",
		"policies": []map[string]string{
			{"action": "provider.use", "resource": "opencode", "effect": "deny"},
			{"action": "provider.use", "resource": "opencode-go", "effect": "deny"},
		},
		"providers": map[string]any{
			"litellm": map[string]any{"name": "Legacy"},
			"canopy": map[string]any{
				"name":     "Leaflow Canopy",
				"package":  "@opencode/ai/providers/openai-compatible",
				"env":      []string{"CANOPY_API_KEY"},
				"settings": map[string]any{"baseURL": srv.URL + "/v1"},
				"models": map[string]any{
					"claude-opus-5-5": map[string]any{"name": "claude-opus-5-5"},
				},
			},
		},
	}
	rawBase, err := json.MarshalIndent(baseCfg, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(basePath, rawBase, 0o644))

	syncer := NewModelSyncer(ModelSyncOptions{
		BaseConfigPath:    basePath,
		ManagedConfigPath: managedPath,
		HTTPClient:        srv.Client(),
		EnvLookup: func(k string) string {
			if k == "CANOPY_API_KEY" {
				return "sk-canopy-live-123"
			}
			return ""
		},
	})

	count, err := syncer.SyncOnce(context.Background())
	require.NoError(t, err)
	require.Equal(t, 3, count)
	require.Equal(t, "Bearer sk-canopy-live-123", seenAuth.Load())

	outBytes, err := os.ReadFile(managedPath)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(outBytes, &out))

	// Must not inject unsolicited top-level `model` when user left it empty.
	require.NotContains(t, out, "model")

	providers := out["providers"].(map[string]any)
	require.NotContains(t, providers, "litellm")

	canopy := providers["canopy"].(map[string]any)
	models := canopy["models"].(map[string]any)
	require.Len(t, models, 3)
	require.NotContains(t, models, "cosyvoice-v3-flash")
	require.NotContains(t, models, "text-embedding-v4")
	require.NotContains(t, models, "decision-model")
	require.NotContains(t, models, "qwen-plus-character")

	claude := models["claude-opus-5-5"].(map[string]any)
	require.Equal(t, "Claude Opus 5.5", claude["name"])
	require.Equal(t, "@opencode/ai/providers/anthropic-compatible", claude["package"])
	claudeCaps := claude["capabilities"].(map[string]any)
	require.Equal(t, true, claudeCaps["tools"])
	require.Equal(t, []any{"text", "image", "pdf"}, claudeCaps["input"])
	require.Equal(t, map[string]any{"supported": true}, claudeCaps["reasoning"])

	gpt := models["gpt-6-astra"].(map[string]any)
	require.Equal(t, "@opencode/ai/providers/openai", gpt["package"])

	ds := models["deepseek-v4.1-flash"].(map[string]any)
	require.NotContains(t, ds, "package")
}

func TestModelSyncerCustomPlainOpenAIGateway(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"my-org/coder-v2","object":"model","created":1790000000}]}`))
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "opencode.base.json")
	managedPath := filepath.Join(tmpDir, "opencode.json")
	rawBase := `{"providers":{"custom":{"name":"Custom","package":"@opencode/ai/providers/openai-compatible","env":["LLM_API_KEY"],"settings":{"baseURL":"` + srv.URL + `/v1"}}}}`
	require.NoError(t, os.WriteFile(basePath, []byte(rawBase), 0o644))

	syncer := NewModelSyncer(ModelSyncOptions{
		BaseConfigPath:    basePath,
		ManagedConfigPath: managedPath,
		HTTPClient:        srv.Client(),
		EnvLookup:         func(string) string { return "sk-custom" },
	})

	count, err := syncer.SyncOnce(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, count)

	outBytes, err := os.ReadFile(managedPath)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(outBytes, &out))
	models := out["providers"].(map[string]any)["custom"].(map[string]any)["models"].(map[string]any)
	m := models["my-org/coder-v2"].(map[string]any)
	require.Equal(t, "my-org/coder-v2", m["modelID"])
	require.Equal(t, true, m["capabilities"].(map[string]any)["tools"])
}

func TestModelSyncerHotOverrideAppliesMCPWithoutRefetchingModels(t *testing.T) {
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"claude-opus-5-5","display_name":"Claude Opus 5.5","created":1793013934,"output_modalities":["text"],"capabilities":{"function_calling":true}}]}`))
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "ro", "opencode.json")
	overridePath := filepath.Join(tmpDir, "managed", ".base-override.json")
	managedPath := filepath.Join(tmpDir, "managed", "opencode.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(basePath), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Dir(managedPath), 0o755))

	initialBase := `{"providers":{"canopy":{"name":"Leaflow Canopy","package":"@opencode/ai/providers/openai-compatible","env":["CANOPY_API_KEY"],"settings":{"baseURL":"` + srv.URL + `/v1"}}}}`
	require.NoError(t, os.WriteFile(basePath, []byte(initialBase), 0o644))

	syncer := NewModelSyncer(ModelSyncOptions{
		BaseConfigPath:     basePath,
		OverrideConfigPath: overridePath,
		ManagedConfigPath:  managedPath,
		HTTPClient:         srv.Client(),
		EnvLookup:          func(string) string { return "sk-canopy" },
	})

	count, err := syncer.SyncOnce(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Equal(t, int32(1), fetches.Load())

	// Control plane hot-pushes a new persistent MCP server via .base-override.json.
	hotOverride := `{"providers":{"canopy":{"name":"Leaflow Canopy","package":"@opencode/ai/providers/openai-compatible","env":["CANOPY_API_KEY"],"settings":{"baseURL":"` + srv.URL + `/v1"}}},"mcp":{"servers":{"docs":{"type":"remote","url":"https://mcp.context7.com/mcp"}}}}`
	require.NoError(t, os.WriteFile(overridePath, []byte(hotOverride), 0o644))

	count2, err := syncer.ApplyBaseConfigUpdate(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, count2)
	require.Equal(t, int32(1), fetches.Load(), "hot MCP update should reuse cached discovered models")

	outBytes, err := os.ReadFile(managedPath)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(outBytes, &out))
	mcpServers := out["mcp"].(map[string]any)["servers"].(map[string]any)
	require.Contains(t, mcpServers, "docs")
	canopyModels := out["providers"].(map[string]any)["canopy"].(map[string]any)["models"].(map[string]any)
	require.Contains(t, canopyModels, "claude-opus-5-5")
}
