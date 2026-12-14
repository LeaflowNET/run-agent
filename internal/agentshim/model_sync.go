package agentshim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	DefaultBaseOpenCodeConfigPath     = "/etc/leaflow-agent/opencode.json"
	DefaultOverrideOpenCodeConfigPath = "/etc/opencode/.base-override.json"
	DefaultManagedOpenCodeConfigPath  = "/etc/opencode/opencode.json"
	DefaultModelSyncInterval          = 10 * time.Minute
	DefaultConfigWatchInterval        = 1 * time.Second
	maxModelsCatalogResponseBytes     = 4 << 20
)

// ModelSyncOptions configures dynamic model discovery from configured OpenAI/Canopy gateways
// and live hot-reload merging into OpenCode v2's managed system config (/etc/opencode/opencode.json).
type ModelSyncOptions struct {
	BaseConfigPath     string
	OverrideConfigPath string
	ManagedConfigPath  string
	HTTPClient         *http.Client
	EnvLookup          func(string) string
	Logger             *slog.Logger
	Interval           time.Duration
	WatchInterval      time.Duration
}

// ModelSyncer merges the read-only control-plane base OpenCode config (or hot-pushed writable
// override `/etc/opencode/.base-override.json`) with dynamically discovered models from
// configured custom/Canopy `/v1/models` endpoints and atomically writes `/etc/opencode/opencode.json`
// (which OpenCode v2 watches and hot-reloads automatically for both models and MCP servers).
type ModelSyncer struct {
	basePath      string
	overridePath  string
	managedPath   string
	httpClient    *http.Client
	envLookup     func(string) string
	logger        *slog.Logger
	interval      time.Duration
	watchInterval time.Duration

	mu           sync.Mutex
	lastWritten  []byte
	lastBasePath string
	lastBaseHash [32]byte
	cachedModels map[string]map[string]any // key: providerID + "|" + baseURL
}

func NewModelSyncer(opts ModelSyncOptions) *ModelSyncer {
	basePath := strings.TrimSpace(opts.BaseConfigPath)
	if basePath == "" {
		basePath = DefaultBaseOpenCodeConfigPath
	}
	overridePath := strings.TrimSpace(opts.OverrideConfigPath)
	if overridePath == "" && basePath == DefaultBaseOpenCodeConfigPath {
		overridePath = DefaultOverrideOpenCodeConfigPath
	}
	managedPath := strings.TrimSpace(opts.ManagedConfigPath)
	if managedPath == "" {
		managedPath = DefaultManagedOpenCodeConfigPath
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	envLookup := opts.EnvLookup
	if envLookup == nil {
		envLookup = os.Getenv
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultModelSyncInterval
	}
	watchInterval := opts.WatchInterval
	if watchInterval <= 0 {
		watchInterval = DefaultConfigWatchInterval
	}
	return &ModelSyncer{
		basePath:      basePath,
		overridePath:  overridePath,
		managedPath:   managedPath,
		httpClient:    client,
		envLookup:     envLookup,
		logger:        logger,
		interval:      interval,
		watchInterval: watchInterval,
		cachedModels:  make(map[string]map[string]any),
	}
}

type discoveredModelsEnvelope struct {
	Data []discoveredModelItem `json:"data"`
}

type discoveredModelCapabilities struct {
	FunctionCalling *bool `json:"function_calling"`
	Reasoning       *struct {
		Supported bool `json:"supported"`
	} `json:"reasoning"`
}

type discoveredModelItem struct {
	ID                 string                       `json:"id"`
	DisplayName        string                       `json:"display_name"`
	Name               string                       `json:"name"`
	Created            int64                        `json:"created"`
	ContextLength      int                          `json:"context_length"`
	MaxOutputTokens    int                          `json:"max_output_tokens"`
	InputModalities    []string                     `json:"input_modalities"`
	OutputModalities   []string                     `json:"output_modalities"`
	SupportedEndpoints []string                     `json:"supported_endpoints"`
	Capabilities       *discoveredModelCapabilities `json:"capabilities"`
}

func (m *ModelSyncer) activeBasePath() string {
	if m.overridePath != "" {
		if _, err := os.Stat(m.overridePath); err == nil {
			return m.overridePath
		}
	}
	return m.basePath
}

// SyncOnce fetches live model catalogs from configured providers, merges with the active base config
// (preferring hot-pushed `.base-override.json` over read-only MountFile), and atomically writes ManagedConfigPath.
func (m *ModelSyncer) SyncOnce(ctx context.Context) (int, error) {
	return m.sync(ctx, true)
}

// ApplyBaseConfigUpdate re-merges a newly hot-pushed base config (e.g. persistent MCP changes)
// using cached discovered models when provider baseURLs have not changed, so MCP hot-reload
// takes effect within <1s with zero redundant network latency.
func (m *ModelSyncer) ApplyBaseConfigUpdate(ctx context.Context) (int, error) {
	return m.sync(ctx, false)
}

func (m *ModelSyncer) sync(ctx context.Context, forceFetch bool) (int, error) {
	srcPath := m.activeBasePath()
	baseBytes, err := os.ReadFile(srcPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Legacy pods may mount /etc/opencode/opencode.json directly without a separate base file.
			return 0, nil
		}
		return 0, fmt.Errorf("read base opencode config %s: %w", srcPath, err)
	}
	baseHash := sha256.Sum256(baseBytes)

	var cfg map[string]any
	if err := json.Unmarshal(baseBytes, &cfg); err != nil {
		return 0, fmt.Errorf("parse base opencode config %s: %w", srcPath, err)
	}

	totalDiscovered := 0
	var fetchErr error

	if providers, ok := cfg["providers"].(map[string]any); ok {
		// Drop legacy litellm alias when canopy is configured directly.
		if _, hasCanopy := providers["canopy"]; hasCanopy {
			delete(providers, "litellm")
		}
		for providerID, rawProv := range providers {
			provMap, ok := rawProv.(map[string]any)
			if !ok || !shouldDiscoverProviderModels(providerID, provMap) {
				continue
			}
			baseURL := extractProviderBaseURL(provMap)
			if baseURL == "" {
				continue
			}
			cacheKey := strings.ToLower(strings.TrimSpace(providerID)) + "|" + baseURL
			var discovered map[string]any
			if !forceFetch {
				m.mu.Lock()
				if cached, ok := m.cachedModels[cacheKey]; ok && len(cached) > 0 {
					discovered = cached
				}
				m.mu.Unlock()
			}
			if discovered == nil {
				apiKey := m.resolveProviderAPIKey(providerID, provMap)
				items, err := m.fetchModels(ctx, providerID, baseURL, apiKey)
				if err != nil {
					m.logger.Warn("model catalog sync failed for provider",
						"provider", providerID,
						"base_url", baseURL,
						"err", err,
					)
					fetchErr = err
					// Keep previous cached models if we have them so a transient outage never empties the picker.
					m.mu.Lock()
					discovered = m.cachedModels[cacheKey]
					m.mu.Unlock()
				} else {
					discovered = buildOpenCodeModelsMap(providerID, items)
					if len(discovered) > 0 {
						m.mu.Lock()
						m.cachedModels[cacheKey] = discovered
						m.mu.Unlock()
					}
				}
			}
			if len(discovered) == 0 {
				continue
			}
			merged := mergeProviderModels(provMap["models"], discovered)
			provMap["models"] = merged
			totalDiscovered += len(discovered)
		}
	}

	rendered, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return totalDiscovered, fmt.Errorf("marshal managed opencode config: %w", err)
	}
	rendered = append(rendered, '\n')

	changed, err := m.writeIfChanged(rendered)
	if err != nil {
		return totalDiscovered, err
	}
	m.mu.Lock()
	m.lastBasePath = srcPath
	m.lastBaseHash = baseHash
	m.mu.Unlock()

	if changed {
		m.logger.Info("updated managed opencode config",
			"source_path", srcPath,
			"managed_path", m.managedPath,
			"discovered_models", totalDiscovered,
		)
	}
	return totalDiscovered, fetchErr
}

// Run continuously watches hot-pushed base config overrides (1s poll for instant MCP hot-reload)
// and periodically refreshes dynamic provider model catalogs (default 10m).
func (m *ModelSyncer) Run(ctx context.Context) {
	if m == nil {
		return
	}
	nextModelSync := m.interval
	if count, err := m.SyncOnce(ctx); err != nil && count == 0 {
		nextModelSync = 30 * time.Second
	}
	modelTimer := time.NewTimer(nextModelSync)
	defer modelTimer.Stop()

	watchTicker := time.NewTicker(m.watchInterval)
	defer watchTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-watchTicker.C:
			srcPath := m.activeBasePath()
			raw, err := os.ReadFile(srcPath)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(raw)
			m.mu.Lock()
			changed := srcPath != m.lastBasePath || sum != m.lastBaseHash
			m.mu.Unlock()
			if !changed {
				continue
			}
			if _, err := m.ApplyBaseConfigUpdate(ctx); err != nil {
				m.logger.Warn("hot-reload of managed opencode config failed (keeping previous config)", "path", srcPath, "err", err)
			}
		case <-modelTimer.C:
			count, err := m.SyncOnce(ctx)
			if err != nil && count == 0 {
				nextModelSync = min(nextModelSync*2, m.interval)
			} else {
				nextModelSync = m.interval
			}
			modelTimer.Reset(nextModelSync)
		}
	}
}

func (m *ModelSyncer) writeIfChanged(content []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.lastWritten) > 0 && bytes.Equal(m.lastWritten, content) {
		return false, nil
	}
	if existing, err := os.ReadFile(m.managedPath); err == nil && bytes.Equal(existing, content) {
		m.lastWritten = slices.Clone(content)
		return false, nil
	}

	dir := filepath.Dir(m.managedPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, fmt.Errorf("ensure managed opencode dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".opencode.json.*")
	if err != nil {
		return false, fmt.Errorf("create temp managed opencode config: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("write temp managed opencode config: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("chmod temp managed opencode config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("close temp managed opencode config: %w", err)
	}
	if err := os.Rename(tmpName, m.managedPath); err != nil {
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("rename managed opencode config: %w", err)
	}
	m.lastWritten = slices.Clone(content)
	return true, nil
}

func shouldDiscoverProviderModels(providerID string, prov map[string]any) bool {
	id := strings.ToLower(strings.TrimSpace(providerID))
	if id == "canopy" || id == "custom" {
		return true
	}
	if pkg, ok := prov["package"].(string); ok && strings.Contains(strings.ToLower(pkg), "openai-compatible") {
		return true
	}
	return false
}

func extractProviderBaseURL(prov map[string]any) string {
	settings, ok := prov["settings"].(map[string]any)
	if !ok {
		return ""
	}
	raw, ok := settings["baseURL"].(string)
	if !ok {
		return ""
	}
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		return ""
	}
	return trimmed
}

func (m *ModelSyncer) resolveProviderAPIKey(providerID string, prov map[string]any) string {
	if rawEnv, ok := prov["env"].([]any); ok {
		for _, item := range rawEnv {
			name, ok := item.(string)
			if !ok || strings.TrimSpace(name) == "" {
				continue
			}
			if val := strings.TrimSpace(m.envLookup(name)); val != "" {
				return val
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(providerID)) {
	case "canopy":
		return strings.TrimSpace(m.envLookup("CANOPY_API_KEY"))
	case "custom":
		if val := strings.TrimSpace(m.envLookup("LLM_API_KEY")); val != "" {
			return val
		}
		return strings.TrimSpace(m.envLookup("OPENAI_API_KEY"))
	default:
		return ""
	}
}

func (m *ModelSyncer) fetchModels(ctx context.Context, providerID, baseURL, apiKey string) ([]discoveredModelItem, error) {
	endpoint := baseURL + "/models"
	items, status, err := m.doFetchModels(ctx, endpoint, apiKey)
	if err == nil {
		return items, nil
	}
	// Canopy serves its public model catalog on /v1/models; if a key isn't ready yet or returned 401/403
	// on a known Leaflow Canopy host, fall back to unauthenticated catalog discovery so the picker stays populated.
	if apiKey != "" && (status == http.StatusUnauthorized || status == http.StatusForbidden) && isLeaflowCanopyURL(providerID, baseURL) {
		if pubItems, _, pubErr := m.doFetchModels(ctx, endpoint, ""); pubErr == nil {
			return pubItems, nil
		}
	}
	return nil, err
}

func (m *ModelSyncer) doFetchModels(ctx context.Context, endpoint, apiKey string) ([]discoveredModelItem, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "leaflow-agent-shim/model-sync")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("GET %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxModelsCatalogResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > maxModelsCatalogResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("models catalog response exceeds %d bytes", maxModelsCatalogResponseBytes)
	}
	var env discoveredModelsEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("decode models catalog: %w", err)
	}
	return env.Data, resp.StatusCode, nil
}

func isLeaflowCanopyURL(providerID, rawURL string) bool {
	if strings.ToLower(strings.TrimSpace(providerID)) != "canopy" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "llm.leaflow.cloud" || host == "canopy.leaflow.cloud" || strings.HasSuffix(host, ".leaflow.cloud")
}

func isChatAgentModel(item discoveredModelItem) bool {
	id := strings.TrimSpace(item.ID)
	if id == "" {
		return false
	}
	lowID := strings.ToLower(id)
	if strings.HasPrefix(lowID, "decision-model") {
		return false
	}
	if len(item.OutputModalities) > 0 && !containsFold(item.OutputModalities, "text") {
		return false
	}
	if len(item.SupportedEndpoints) > 0 {
		hasChatEP := containsFold(item.SupportedEndpoints, "/v1/chat/completions") ||
			containsFold(item.SupportedEndpoints, "/v1/messages") ||
			containsFold(item.SupportedEndpoints, "/v1/responses")
		if !hasChatEP {
			return false
		}
	}
	// When the gateway exposes structured capabilities (like Canopy), require tool-calling support
	// so non-agent roleplay / classifier models do not pollute the coding harness model list.
	if item.Capabilities != nil {
		if item.Capabilities.FunctionCalling == nil || !*item.Capabilities.FunctionCalling {
			return false
		}
	}
	return true
}

func buildOpenCodeModelsMap(providerID string, items []discoveredModelItem) map[string]any {
	out := make(map[string]any, len(items))
	isCanopy := strings.ToLower(strings.TrimSpace(providerID)) == "canopy"
	for _, item := range items {
		if !isChatAgentModel(item) {
			continue
		}
		id := strings.TrimSpace(item.ID)
		name := strings.TrimSpace(item.DisplayName)
		if name == "" {
			name = strings.TrimSpace(item.Name)
		}
		if name == "" {
			name = id
		}

		entry := map[string]any{
			"name":    name,
			"modelID": id,
		}
		if item.Created > 1_000_000_000 {
			entry["releaseDate"] = time.Unix(item.Created, 0).UTC().Format("2006-01-02")
		}

		if item.ContextLength > 0 || item.MaxOutputTokens > 0 {
			limit := map[string]int{}
			if item.ContextLength > 0 {
				limit["context"] = item.ContextLength
			}
			if item.MaxOutputTokens > 0 {
				limit["output"] = item.MaxOutputTokens
			}
			entry["limit"] = limit
		}

		toolsSupported := true
		if item.Capabilities != nil && item.Capabilities.FunctionCalling != nil {
			toolsSupported = *item.Capabilities.FunctionCalling
		}
		caps := map[string]any{
			"tools":  toolsSupported,
			"input":  mapOpenCodeInputModalities(item.InputModalities),
			"output": []string{"text"},
		}
		if item.Capabilities != nil && item.Capabilities.Reasoning != nil && item.Capabilities.Reasoning.Supported {
			caps["reasoning"] = map[string]any{"supported": true}
		}
		entry["capabilities"] = caps

		// Route Canopy models to their native OpenCode v2 protocol packages when supported
		// (e.g. Claude -> Anthropic Messages API for prompt caching, GPT -> OpenAI Responses API).
		if isCanopy && len(item.SupportedEndpoints) > 0 {
			lowID := strings.ToLower(id)
			switch {
			case strings.HasPrefix(lowID, "claude") && containsFold(item.SupportedEndpoints, "/v1/messages"):
				entry["package"] = "@opencode/ai/providers/anthropic-compatible"
			case (strings.HasPrefix(lowID, "gpt-") || strings.HasPrefix(lowID, "o1") || strings.HasPrefix(lowID, "o3") || strings.HasPrefix(lowID, "o4")) &&
				containsFold(item.SupportedEndpoints, "/v1/responses"):
				entry["package"] = "@opencode/ai/providers/openai"
			}
		}

		out[id] = entry
	}
	return out
}

func mapOpenCodeInputModalities(raw []string) []string {
	if len(raw) == 0 {
		return []string{"text"}
	}
	seen := make(map[string]struct{}, len(raw)+1)
	out := make([]string, 0, len(raw)+1)
	add := func(m string) {
		if _, ok := seen[m]; ok {
			return
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	for _, r := range raw {
		switch strings.ToLower(strings.TrimSpace(r)) {
		case "text":
			add("text")
		case "image":
			add("image")
		case "file", "pdf":
			add("pdf")
		case "audio":
			add("audio")
		case "video":
			add("video")
		}
	}
	if len(out) == 0 {
		return []string{"text"}
	}
	return out
}

func mergeProviderModels(existingRaw any, discovered map[string]any) map[string]any {
	merged := make(map[string]any, len(discovered))
	for id, val := range discovered {
		merged[id] = val
	}
	existingMap, ok := existingRaw.(map[string]any)
	if !ok {
		return merged
	}
	for id, rawOverride := range existingMap {
		overrideMap, ok := rawOverride.(map[string]any)
		if !ok {
			merged[id] = rawOverride
			continue
		}
		baseMap, hasDiscovered := merged[id].(map[string]any)
		if !hasDiscovered {
			// User-configured explicit model not in /v1/models: preserve it verbatim.
			merged[id] = overrideMap
			continue
		}
		// Keep discovered capabilities/limits/protocol while letting explicit base keys win.
		combined := make(map[string]any, len(baseMap)+len(overrideMap))
		for k, v := range baseMap {
			combined[k] = v
		}
		for k, v := range overrideMap {
			// Don't clobber discovered display name when base only set name == id placeholder.
			if k == "name" {
				if s, isStr := v.(string); isStr && s == id {
					continue
				}
			}
			combined[k] = v
		}
		merged[id] = combined
	}
	return merged
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}
