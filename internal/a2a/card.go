package a2a

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/LeaflowNET/run-agent/internal/auth"
	"github.com/LeaflowNET/run-agent/internal/config"
)

func (h *Handler) handleAgentCard(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent shim not configured"})
		return
	}
	if !snap.Config.A2AEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "A2A protocol is disabled for this agent"})
		return
	}
	if strings.EqualFold(snap.Config.CardVisibility, "authenticated") {
		if _, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke); status != 0 {
			h.auth.WriteError(w, r, status, msg)
			return
		}
	}
	extended := !strings.EqualFold(snap.Config.CardVisibility, "public")
	writeJSON(w, http.StatusOK, buildAgentCard(snap.Config, r, extended))
}

func (h *Handler) handleExtendedAgentCard(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil {
		writeRESTError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "agent shim not configured")
		return
	}
	if !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	if _, status, msg := h.auth.Authenticate(r, auth.ScopeA2AInvoke); status != 0 {
		h.auth.WriteError(w, r, status, msg)
		return
	}
	if !checkRESTVersion(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, buildAgentCard(snap.Config, r, true))
}

// handleOAuthProtectedResource serves RFC 9728 OAuth 2.0 Protected Resource Metadata so
// standard A2A clients (including `a2a auth login` and `--oauth auto`) can discover the
// Leaflow Run OAuth 2.0 Authorization Server automatically.
func (h *Handler) handleOAuthProtectedResource(w http.ResponseWriter, r *http.Request) {
	snap := h.config.Snapshot()
	if snap == nil || !snap.Config.A2AEnabled {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "A2A protocol is disabled for this agent")
		return
	}
	issuer := strings.TrimRight(strings.TrimSpace(snap.Config.OAuthIssuer), "/")
	if issuer == "" {
		writeRESTError(w, http.StatusNotFound, "NOT_FOUND", "OAuth 2.0 is not configured for this agent")
		return
	}
	baseURL := config.ResolveAgentBaseURL(snap.Config, r)
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 baseURL,
		"authorization_servers":    []string{issuer},
		"scopes_supported":         []string{auth.ScopeA2AInvoke, auth.ScopeAgentAdmin},
		"bearer_methods_supported": []string{"header"},
	})
}

func buildAgentCard(cfg config.ShimConfig, r *http.Request, extended bool) map[string]any {
	baseURL := config.ResolveAgentBaseURL(cfg, r)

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
							auth.ScopeA2AInvoke:  "Invoke A2A protocol endpoints",
							auth.ScopeAgentAdmin: "Manage OpenCode Harness sessions and tools",
						},
					},
				},
			},
		}
		securityRequirements = append(securityRequirements, map[string]any{
			"schemes": map[string]any{
				"oauth2Auth": map[string]any{
					"list": []string{auth.ScopeA2AInvoke},
				},
			},
		})
	}

	return map[string]any{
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
			"pushNotifications": true,
			"extendedAgentCard": true,
		},
		"defaultInputModes":    []string{"text/plain", "application/json"},
		"defaultOutputModes":   []string{"text/plain", "application/json"},
		"skills":               skills,
		"securitySchemes":      securitySchemes,
		"securityRequirements": securityRequirements,
	}
}
