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
	if token == "" {
		return nil, http.StatusUnauthorized, "missing Bearer token"
	}

	// Path 1: Long-lived Agent API Key (`lfag_live_...`), verified locally against SHA-256 hashes in shim.json.
	if strings.HasPrefix(token, apiKeyPrefix) {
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

func writeAuthError(w http.ResponseWriter, status int, msg string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="leaflow-agent"`)
	}
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    authErrorCode(status),
			"message": msg,
		},
	})
}

func authErrorCode(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "UNAUTHORIZED"
	case http.StatusForbidden:
		return "FORBIDDEN"
	case http.StatusServiceUnavailable:
		return "UNAVAILABLE"
	default:
		return "AUTH_ERROR"
	}
}

func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}
