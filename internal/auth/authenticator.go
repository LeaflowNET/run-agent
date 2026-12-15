package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/LeaflowNET/run-agent/internal/config"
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

func (id *Identity) IsAdmin() bool {
	if id == nil {
		return false
	}
	return HasScope(id.Scopes, ScopeAgentAdmin)
}

func (id *Identity) OwnerID() string {
	if id == nil {
		return ""
	}
	if id.KeyID != "" {
		return "key:" + id.KeyID
	}
	if id.UserID != "" {
		return "user:" + id.UserID
	}
	return ""
}

func (id *Identity) CanAccessOwner(owner string) bool {
	if id == nil {
		return false
	}
	if id.IsAdmin() || owner == "" {
		return true
	}
	return id.OwnerID() != "" && id.OwnerID() == owner
}

type parsedAPIKey struct {
	ID        string
	Name      string
	KeyPrefix string
	Hash      [32]byte
	Scopes    []string
	ExpiresAt int64
}

type compiledAuthState struct {
	snap     *config.Snapshot
	verifier *Verifier
	keys     []parsedAPIKey
}

// Authenticator validates Agent API keys and Ed25519 session tokens against the hot-reloaded config.
type Authenticator struct {
	config *config.Reloader
	clock  func() time.Time
	cached atomic.Pointer[compiledAuthState]
}

func NewAuthenticator(reloader *config.Reloader, clock func() time.Time) *Authenticator {
	return &Authenticator{
		config: reloader,
		clock:  clock,
	}
}

func (a *Authenticator) now() time.Time {
	if a != nil && a.clock != nil {
		return a.clock()
	}
	return time.Now()
}

func (a *Authenticator) compiled() *compiledAuthState {
	if a == nil || a.config == nil {
		return nil
	}
	snap := a.config.Snapshot()
	if snap == nil {
		return nil
	}
	if cur := a.cached.Load(); cur != nil && cur.snap == snap {
		return cur
	}
	var verifier *Verifier
	if pub := strings.TrimSpace(snap.Config.SessionTokenPubB64); pub != "" {
		if v, err := NewVerifierFromBase64(pub); err == nil {
			if a.clock != nil {
				v.now = a.clock
			}
			verifier = v
		}
	}
	keys := make([]parsedAPIKey, 0, len(snap.Config.APIKeys))
	for _, k := range snap.Config.APIKeys {
		rawHash, err := hex.DecodeString(strings.TrimSpace(k.SHA256Hex))
		if err != nil || len(rawHash) != 32 {
			continue
		}
		var hashArr [32]byte
		copy(hashArr[:], rawHash)
		scopes := k.Scopes
		if len(scopes) == 0 {
			scopes = []string{ScopeA2AInvoke}
		}
		keys = append(keys, parsedAPIKey{
			ID:        k.ID,
			Name:      k.Name,
			KeyPrefix: k.KeyPrefix,
			Hash:      hashArr,
			Scopes:    scopes,
			ExpiresAt: k.ExpiresAt,
		})
	}
	next := &compiledAuthState{
		snap:     snap,
		verifier: verifier,
		keys:     keys,
	}
	a.cached.Store(next)
	return next
}

// Authenticate verifies Authorization: Bearer or X-API-Key credentials and enforces requiredScope.
// Returns (identity, 0, "") on success or (nil, httpStatus, message) on failure.
func (a *Authenticator) Authenticate(r *http.Request, requiredScope string) (*Identity, int, string) {
	st := a.compiled()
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
		nowUnix := a.now().UTC().Unix()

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
		if requiredScope != "" && !HasScope(matched.Scopes, requiredScope) {
			return nil, http.StatusForbidden, "insufficient scope for this endpoint"
		}
		return &Identity{
			Method:    "api_key",
			KeyID:     matched.ID,
			KeyName:   matched.Name,
			ProjectID: st.snap.Config.ProjectID,
			AgentID:   st.snap.Config.AgentID,
			Scopes:    matched.Scopes,
		}, 0, ""
	}

	// Path 2: Short-lived Ed25519 Session Token minted by run-userapi (`POST /api/v1/agents/{id}/session-token`).
	if st.verifier == nil {
		return nil, http.StatusUnauthorized, "session token verification not configured"
	}
	claims, err := st.verifier.Verify(token, st.snap.Config.AgentID, requiredScope)
	if err != nil {
		switch {
		case errors.Is(err, ErrScopeMismatch):
			return nil, http.StatusForbidden, "insufficient scope for this endpoint"
		case errors.Is(err, ErrExpiredToken):
			return nil, http.StatusUnauthorized, "session token expired"
		case errors.Is(err, ErrAgentMismatch):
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

// WriteError writes an RFC 9728 / A2A v1.0 compliant JSON auth error response with WWW-Authenticate.
func (a *Authenticator) WriteError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if status == http.StatusUnauthorized {
		challenge := `Bearer realm="leaflow-agent"`
		if a != nil && a.config != nil {
			if snap := a.config.Snapshot(); snap != nil {
				if issuer := strings.TrimRight(strings.TrimSpace(snap.Config.OAuthIssuer), "/"); issuer != "" {
					if baseURL := config.ResolveAgentBaseURL(snap.Config, r); baseURL != "" {
						challenge = `Bearer realm="leaflow-agent", resource_metadata="` + baseURL + `/.well-known/oauth-protected-resource"`
					}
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
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": errObj,
	})
}

func authErrorReason(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "UNAUTHENTICATED"
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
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
		return "AUTH_ERROR"
	}
}
