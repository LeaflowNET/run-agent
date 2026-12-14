// Package agenttoken implements stateless, short-lived Ed25519 signed Bearer tokens
// minted by central run-userapi (POST /api/v1/agents/{id}/session-token) and verified
// strictly offline inside each Agent container's leaflow-agent-shim.
//
// Security properties:
//   - Asymmetric split: run-userapi holds ONLY the Ed25519 private signing seed;
//     Agent containers receive ONLY the 32-byte public verification key in shim.json.
//     Compromise of any Agent container cannot forge session tokens for any Agent or project.
//   - Domain-separated signing input ("leaflow-run-agent-session-v1\n") ensures zero
//     cross-protocol replay with edgeticket tokens.
//   - Narrow binding: every token is bound to (project_id, agent_id, scopes) and expires
//     in <= 15 minutes by default.
package agenttoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	ScopeA2AInvoke  = "a2a:invoke"
	ScopeAgentAdmin = "agent:admin"

	CurrentVersion = 1
	DefaultTTL     = 15 * time.Minute
	MaxAllowedTTL  = 1 * time.Hour
	clockSkew      = 5 * time.Second
	maxTokenBytes  = 4096

	signingDomain = "leaflow-run-agent-session-v1\n"
)

var (
	ErrInvalidKey       = errors.New("agenttoken: invalid ed25519 key")
	ErrMalformedToken   = errors.New("agenttoken: malformed token")
	ErrInvalidSignature = errors.New("agenttoken: invalid signature")
	ErrExpiredToken     = errors.New("agenttoken: token expired")
	ErrScopeMismatch    = errors.New("agenttoken: insufficient scope")
	ErrAgentMismatch    = errors.New("agenttoken: token agent mismatch")
	ErrInvalidScope     = errors.New("agenttoken: invalid scope")
)

// IsValidScope reports whether scope is an allowed Agent session/API-key scope.
func IsValidScope(scope string) bool {
	switch scope {
	case ScopeA2AInvoke, ScopeAgentAdmin:
		return true
	default:
		return false
	}
}

// NormalizeScopes validates, deduplicates, and canonicalizes a non-empty scope list.
func NormalizeScopes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, ErrInvalidScope
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		trimmed := strings.TrimSpace(s)
		if !IsValidScope(trimmed) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidScope, s)
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil, ErrInvalidScope
	}
	return out, nil
}

// HasScope reports whether granted satisfies required (agent:admin implies a2a:invoke).
func HasScope(granted []string, required string) bool {
	if required == "" {
		return true
	}
	for _, s := range granted {
		if s == required || s == ScopeAgentAdmin {
			return true
		}
	}
	return false
}

// Claims are the signed authorization assertions embedded in a short-lived Agent session token.
type Claims struct {
	Version   int      `json:"v"`
	JTI       string   `json:"jti"`
	UserID    string   `json:"sub,omitempty"`
	ProjectID string   `json:"pid"`
	AgentID   string   `json:"aid"`
	Scopes    []string `json:"scp"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
}

// MintInput supplies the bound resource claims for issuing a new Agent session token.
type MintInput struct {
	UserID    string
	ProjectID string
	AgentID   string
	Scopes    []string
	TTL       time.Duration
}

// Signer mints Ed25519-signed Agent session tokens on central run-userapi.
type Signer struct {
	priv ed25519.PrivateKey
	now  func() time.Time
}

// Verifier verifies Ed25519-signed session tokens statelessly inside leaflow-agent-shim.
type Verifier struct {
	pub ed25519.PublicKey
	now func() time.Time
}

// GenerateKeyPairBase64 mints a fresh Ed25519 keypair encoded as standard base64.
func GenerateKeyPairBase64() (privSeedB64, pubB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()),
		base64.StdEncoding.EncodeToString(pub),
		nil
}

// NewSignerFromBase64 builds a Signer from a base64-encoded 32-byte Ed25519 seed
// or 64-byte Ed25519 private key.
func NewSignerFromBase64(b64 string) (*Signer, error) {
	raw, err := decodeFlexBase64(b64)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	var priv ed25519.PrivateKey
	switch len(raw) {
	case ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(raw)
	case ed25519.PrivateKeySize:
		priv = ed25519.PrivateKey(append([]byte(nil), raw...))
	default:
		return nil, fmt.Errorf("%w: expected 32-byte seed or 64-byte private key, got %d bytes", ErrInvalidKey, len(raw))
	}
	return &Signer{
		priv: priv,
		now:  time.Now,
	}, nil
}

// PublicKeyBase64 returns the base64-encoded 32-byte public key corresponding to this Signer.
func (s *Signer) PublicKeyBase64() string {
	if s == nil || len(s.priv) != ed25519.PrivateKeySize {
		return ""
	}
	pub := s.priv.Public().(ed25519.PublicKey)
	return base64.StdEncoding.EncodeToString(pub)
}

// Mint signs a bounded Claims payload into a compact `<b64url(json)>.<b64url(sig)>` Bearer token.
func (s *Signer) Mint(in MintInput) (string, Claims, error) {
	if s == nil || len(s.priv) != ed25519.PrivateKeySize {
		return "", Claims{}, ErrInvalidKey
	}
	scopes, err := NormalizeScopes(in.Scopes)
	if err != nil {
		return "", Claims{}, err
	}
	projectID := strings.TrimSpace(in.ProjectID)
	agentID := strings.TrimSpace(in.AgentID)
	if projectID == "" || agentID == "" {
		return "", Claims{}, fmt.Errorf("%w: project_id and agent_id are required", ErrMalformedToken)
	}
	ttl := in.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxAllowedTTL {
		ttl = MaxAllowedTTL
	}
	now := s.now().UTC()
	claims := Claims{
		Version:   CurrentVersion,
		JTI:       uuid.Must(uuid.NewV7()).String(),
		UserID:    strings.TrimSpace(in.UserID),
		ProjectID: projectID,
		AgentID:   agentID,
		Scopes:    slices.Clone(scopes),
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", Claims{}, err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := ed25519.Sign(s.priv, signingMessage(payloadB64))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	return payloadB64 + "." + sigB64, claims, nil
}

// NewVerifierFromBase64 builds a read-only Verifier from a base64-encoded 32-byte Ed25519 public key.
func NewVerifierFromBase64(b64 string) (*Verifier, error) {
	raw, err := decodeFlexBase64(b64)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: expected 32-byte public key, got %d bytes", ErrInvalidKey, len(raw))
	}
	return &Verifier{
		pub: ed25519.PublicKey(append([]byte(nil), raw...)),
		now: time.Now,
	}, nil
}

// Verify cryptographically authenticates token and enforces expiration, agent binding, and optional scope.
func (v *Verifier) Verify(token, expectedAgentID, requiredScope string) (*Claims, error) {
	if v == nil || len(v.pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidKey
	}
	trimmed := strings.TrimSpace(token)
	if trimmed == "" || len(trimmed) > maxTokenBytes {
		return nil, ErrMalformedToken
	}
	payloadB64, sigB64, ok := strings.Cut(trimmed, ".")
	if !ok || payloadB64 == "" || sigB64 == "" || strings.ContainsRune(sigB64, '.') {
		return nil, ErrMalformedToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrMalformedToken
	}
	// Verify Ed25519 signature BEFORE decoding/parsing untrusted JSON payload.
	if !ed25519.Verify(v.pub, signingMessage(payloadB64), sig) {
		return nil, ErrInvalidSignature
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, ErrMalformedToken
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, ErrMalformedToken
	}
	if claims.Version != CurrentVersion {
		return nil, ErrMalformedToken
	}
	nowUnix := v.now().UTC().Unix()
	if claims.ExpiresAt <= 0 || claims.IssuedAt <= 0 || claims.ExpiresAt < claims.IssuedAt {
		return nil, ErrMalformedToken
	}
	if claims.ExpiresAt-claims.IssuedAt > int64(MaxAllowedTTL.Seconds()) {
		return nil, ErrMalformedToken
	}
	if nowUnix > claims.ExpiresAt+int64(clockSkew.Seconds()) {
		return nil, ErrExpiredToken
	}
	if claims.IssuedAt > nowUnix+30 {
		return nil, ErrExpiredToken
	}
	if strings.TrimSpace(claims.ProjectID) == "" || strings.TrimSpace(claims.AgentID) == "" {
		return nil, ErrMalformedToken
	}
	if strings.TrimSpace(expectedAgentID) == "" || claims.AgentID != expectedAgentID {
		return nil, ErrAgentMismatch
	}
	if _, err := NormalizeScopes(claims.Scopes); err != nil {
		return nil, ErrScopeMismatch
	}
	if requiredScope != "" && !HasScope(claims.Scopes, requiredScope) {
		return nil, ErrScopeMismatch
	}
	return &claims, nil
}

func signingMessage(payloadB64 string) []byte {
	out := make([]byte, len(signingDomain)+len(payloadB64))
	copy(out, signingDomain)
	copy(out[len(signingDomain):], payloadB64)
	return out
}

func decodeFlexBase64(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty key")
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}
