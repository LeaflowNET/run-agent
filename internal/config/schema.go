// Package config defines the in-container shim configuration schema, hot-reloader,
// and symlink-safe workspace path jail primitives.
package config

import (
	"net/http"
	"strings"
)

const (
	DefaultShimConfigPath   = "/etc/leaflow-agent/shim.json"
	DefaultShimOverridePath = "/etc/opencode/.shim-override.json"
	DefaultDataRootDir      = "/data"
	DefaultWorkspaceDir     = "/data/workspace"
	DefaultSessionsRootDir  = "/data/sessions"
)

// MCPServer declares one Model Context Protocol server mounted into an Agent's OpenCode runtime.
// Type must be "remote" (streamable HTTP / SSE endpoint) or "local" (stdio command in container).
// Never embed plaintext credentials here — reference Vault-injected env vars via "{env:VAR_NAME}".
type MCPServer struct {
	Name        string            `json:"name"`
	Type        string            `json:"type"` // "remote" or "local"
	URL         string            `json:"url,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Command     []string          `json:"command,omitempty"`
	Environment map[string]string `json:"environment,omitempty"`
	Enabled     *bool             `json:"enabled,omitempty"`
	TimeoutMs   int               `json:"timeout_ms,omitempty"`
}

// A2ASkill declares one skill entry exposed in the Agent's A2A v1.0 AgentCard.
type A2ASkill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Examples    []string `json:"examples,omitempty"`
	InputModes  []string `json:"input_modes,omitempty"`
	OutputModes []string `json:"output_modes,omitempty"`
}

// ShimKeyEntry holds non-sensitive public verification metadata for one active Agent API key
// injected into /etc/leaflow-agent/shim.json (plaintext keys are never written to disk or DB).
type ShimKeyEntry struct {
	ID        string   `json:"id"`
	Name      string   `json:"name,omitempty"`
	KeyPrefix string   `json:"key_prefix,omitempty"`
	SHA256Hex string   `json:"sha256_hex"`
	Scopes    []string `json:"scopes"`
	ExpiresAt int64    `json:"expires_at,omitempty"`
}

// ShimConfig is rendered by Run's control plane to /etc/leaflow-agent/shim.json via Pod.MountFiles
// and hot-reloaded in-place by leaflow-agent-shim when API keys or Agent Card metadata change.
type ShimConfig struct {
	AgentID               string         `json:"agent_id"`
	ProjectID             string         `json:"project_id"`
	Slug                  string         `json:"slug"`
	Name                  string         `json:"name"`
	Description           string         `json:"description,omitempty"`
	AgentURL              string         `json:"agent_url,omitempty"`
	HarnessType           string         `json:"harness_type"`
	PermissionsMode       string         `json:"permissions_mode,omitempty"`
	AutoReviewPermissions *bool          `json:"auto_review_permissions,omitempty"`
	A2AEnabled            bool           `json:"a2a_enabled"`
	CardVisibility        string         `json:"card_visibility"` // "public" | "authenticated"
	WorkspaceMode         string         `json:"workspace_mode"`  // "shared" | "per_session"
	A2AWorkspaceMode      string         `json:"a2a_workspace_mode"`
	DefaultWorkspaceDir   string         `json:"default_workspace_dir"`
	SessionsRootDir       string         `json:"sessions_root_dir"`
	DataRootDir           string         `json:"data_root_dir"`
	A2ASkills             []A2ASkill     `json:"a2a_skills,omitempty"`
	OAuthIssuer           string         `json:"oauth_issuer,omitempty"`
	SessionTokenPubB64    string         `json:"session_token_pub_b64,omitempty"`
	APIKeys               []ShimKeyEntry `json:"api_keys,omitempty"`
	ConfigGeneration      int64          `json:"config_generation"`
}

// EffectiveA2AWorkspaceMode resolves "inherit" against the Agent's base workspace_mode.
func EffectiveA2AWorkspaceMode(cfg ShimConfig) string {
	mode := strings.ToLower(strings.TrimSpace(cfg.A2AWorkspaceMode))
	if mode == "" || mode == "inherit" {
		mode = strings.ToLower(strings.TrimSpace(cfg.WorkspaceMode))
	}
	if mode != "shared" {
		return "per_session"
	}
	return "shared"
}

// AutoReviewEnabled reports whether model-based supervised permission auto-review is active.
func AutoReviewEnabled(cfg ShimConfig) bool {
	if !strings.EqualFold(strings.TrimSpace(cfg.PermissionsMode), "supervised") {
		return false
	}
	if cfg.AutoReviewPermissions != nil {
		return *cfg.AutoReviewPermissions
	}
	// Default ON for supervised agents unless explicitly disabled.
	return true
}

// ResolveAgentBaseURL resolves the externally reachable HTTPS base URL for this Agent.
func ResolveAgentBaseURL(cfg ShimConfig, r *http.Request) string {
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
