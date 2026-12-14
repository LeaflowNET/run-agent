package agentshim

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/LeaflowNET/run-agent/internal/agenttoken"
)

const apiKeyPrefix = "lfag_"

// Identity represents a verified caller authenticated via either an Agent API key or an Ed25519 session token.
type Identity struct {
	Method    string
	KeyID     string
	KeyName   string
	UserID    string
	ProjectID string
	AgentID   string
	Scopes    []string
}

func (s *Server) authenticate(r *http.Request, requiredScope string) (*Identity, int, string) {
	st := s.config.State()
	if st == nil {
		return nil, http.StatusServiceUnavailable, "agent shim configuration unavailable"
	}

	token := extractBearerToken(r.Header.Get("Authorization"))
	fromAPIKeyHeader := false
	if token == "" {
		if keyHdr := strings.TrimSpace(r.Header.Get("X-API-Key")); keyHdr != "" {
			token = keyHdr
			fromAPIKeyHeader = true
		}
	}
	if token == "" {
		return nil, http.StatusUnauthorized, "missing credentials (provide Authorization: Bearer <token> or X-API-Key: <lfag_...>)"
	}

	// Path 1: Long-lived Agent API Key (`lfag_live_...`), verified locally against SHA-256 hashes in shim.json.
	if fromAPIKeyHeader || strings.HasPrefix(token, apiKeyPrefix) {
		if !strings.HasPrefix(token, apiKeyPrefix) {
			return nil, http.StatusUnauthorized, "invalid agent API key"
		}
		sum := sha256.Sum256([]byte(token))
		nowUnix := s.now().UTC().Unix()

		var matched *parsedAPIKey
		for i := range st.keys {
			k := &st.keys[i]
			if subtle.ConstantTimeCompare(sum[:], k.Hash[:]) == 1 {
				matched = k
			}
		}
		if matched == nil {
			return nil, http.StatusUnauthorized, "invalid agent API key"
		}
		if matched.ExpiresAt > 0 && nowUnix > matched.ExpiresAt {
			return nil, http.StatusUnauthorized, "agent API key expired"
		}
		if requiredScope != "" && !agenttoken.HasScope(matched.Scopes, requiredScope) {
			return nil, http.StatusForbidden, "insufficient scope for this endpoint"
		}
		return &Identity{
			Method:    "api_key",
			KeyID:     matched.ID,
			KeyName:   matched.Name,
			ProjectID: st.cfg.ProjectID,
			AgentID:   st.cfg.AgentID,
			Scopes:    matched.Scopes,
		}, 0, ""
	}

	// Path 2: Short-lived Ed25519 Session Token minted by run-userapi (`POST /api/v1/agents/{id}/session-token`).
	if st.verifier == nil {
		return nil, http.StatusUnauthorized, "session token verification not configured"
	}
	claims, err := st.verifier.Verify(token, st.cfg.AgentID, requiredScope)
	if err != nil {
		switch {
		case errors.Is(err, agenttoken.ErrScopeMismatch):
			return nil, http.StatusForbidden, "insufficient scope for this endpoint"
		case errors.Is(err, agenttoken.ErrExpiredToken):
			return nil, http.StatusUnauthorized, "session token expired"
		case errors.Is(err, agenttoken.ErrAgentMismatch):
			return nil, http.StatusUnauthorized, "session token is not valid for this agent"
		default:
			return nil, http.StatusUnauthorized, "invalid session token"
		}
	}
	return &Identity{
		Method:    "session_token",
		UserID:    claims.UserID,
		ProjectID: claims.ProjectID,
		AgentID:   claims.AgentID,
		Scopes:    claims.Scopes,
	}, 0, ""
}

func extractBearerToken(header string) string {
	h := strings.TrimSpace(header)
	if len(h) <= 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}

func (s *Server) writeAuthError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if status == http.StatusUnauthorized {
		challenge := `Bearer realm="leaflow-agent"`
		if st := s.config.State(); st != nil {
			if issuer := strings.TrimRight(strings.TrimSpace(st.cfg.OAuthIssuer), "/"); issuer != "" {
				if baseURL := resolveAgentBaseURL(st.cfg, r); baseURL != "" {
					challenge = `Bearer realm="leaflow-agent", resource_metadata="` + baseURL + `/.well-known/oauth-protected-resource"`
				}
			}
		}
		w.Header().Set("WWW-Authenticate", challenge)
	}
	errObj := map[string]any{
		"code":    status,
		"status":  authErrorCode(status),
		"message": msg,
	}
	if reason := authErrorReason(status); reason != "" {
		errObj["details"] = []map[string]any{
			{
				"@type":  "type.googleapis.com/google.rpc.ErrorInfo",
				"reason": reason,
				"domain": "a2a-protocol.org",
			},
		}
	}
	writeJSON(w, status, map[string]any{
		"error": errObj,
	})
}

func writeAuthError(w http.ResponseWriter, status int, msg string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="leaflow-agent"`)
	}
	errObj := map[string]any{
		"code":    status,
		"status":  authErrorCode(status),
		"message": msg,
	}
	if reason := authErrorReason(status); reason != "" {
		errObj["details"] = []map[string]any{
			{
				"@type":  "type.googleapis.com/google.rpc.ErrorInfo",
				"reason": reason,
				"domain": "a2a-protocol.org",
			},
		}
	}
	writeJSON(w, status, map[string]any{
		"error": errObj,
	})
}

func authErrorReason(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "UNAUTHENTICATED"
	case http.StatusForbidden:
		return "UNAUTHORIZED"
	default:
		return ""
	}
}

func authErrorCode(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "UNAUTHENTICATED"
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
	case http.StatusServiceUnavailable:
		return "UNAVAILABLE"
	default:
		return "INTERNAL"
	}
}

func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}
