package agentshim

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LeaflowNET/run-agent/internal/agentspec"
	"github.com/LeaflowNET/run-agent/internal/agenttoken"
)

const (
	maxReviewHistory        = 64
	maxConcurrentReviews    = 4
	modelReviewTimeout      = 20 * time.Second
	maxSeenReviewedRequests = 512
)

// PermissionReviewRecord captures the outcome of one automated permission review pass
// so operators and the Console Chat UI can audit auto-approved, denied, and escalated actions.
type PermissionReviewRecord struct {
	RequestID  string    `json:"request_id"`
	SessionID  string    `json:"session_id"`
	Action     string    `json:"action"`
	Resources  []string  `json:"resources,omitempty"`
	Decision   string    `json:"decision"` // "allow" | "deny" | "escalate"
	Source     string    `json:"source"`   // "guardrail" | "model" | "fallback"
	Reason     string    `json:"reason"`
	ReviewedAt time.Time `json:"reviewed_at"`
}

// AutoReviewer watches OpenCode v2 `permission.asked` events in `supervised` mode,
// applies deterministic hard safety guardrails first, and invokes OpenCode's session-contextual
// model reviewer (`POST /api/session/{id}/generate`) to auto-approve safe operations,
// deny clearly malicious ones, and escalate ambiguous/high-impact actions to a human (fail-closed).
type AutoReviewer struct {
	config   *ConfigReloader
	opencode *OpenCodeClient
	logger   *slog.Logger
	clock    func() time.Time
	sem      chan struct{}

	mu       sync.Mutex
	inFlight map[string]struct{}
	seen     map[string]time.Time
	history  []PermissionReviewRecord
}

func NewAutoReviewer(cfg *ConfigReloader, oc *OpenCodeClient, logger *slog.Logger) *AutoReviewer {
	if logger == nil {
		logger = slog.Default()
	}
	return &AutoReviewer{
		config:   cfg,
		opencode: oc,
		logger:   logger,
		clock:    time.Now,
		sem:      make(chan struct{}, maxConcurrentReviews),
		inFlight: make(map[string]struct{}),
		seen:     make(map[string]time.Time),
	}
}

func autoReviewEnabledForConfig(cfg agentspec.ShimConfig) bool {
	if !strings.EqualFold(strings.TrimSpace(cfg.PermissionsMode), "supervised") {
		return false
	}
	if cfg.AutoReviewPermissions != nil {
		return *cfg.AutoReviewPermissions
	}
	// Default ON for supervised agents unless explicitly disabled.
	return true
}

func (a *AutoReviewer) now() time.Time {
	if a.clock != nil {
		return a.clock()
	}
	return time.Now()
}

// RecentReviews returns up to maxReviewHistory review verdicts newest-first.
func (a *AutoReviewer) RecentReviews() []PermissionReviewRecord {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]PermissionReviewRecord, len(a.history))
	for i := range a.history {
		out[i] = a.history[len(a.history)-1-i]
	}
	return out
}

func (a *AutoReviewer) recordReview(rec PermissionReviewRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.history = append(a.history, rec)
	if len(a.history) > maxReviewHistory {
		a.history = a.history[len(a.history)-maxReviewHistory:]
	}
}

// Run subscribes to OpenCode v2 permission events and continuously reviews pending requests until ctx is cancelled.
func (a *AutoReviewer) Run(ctx context.Context) {
	if a == nil || a.opencode == nil {
		return
	}
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		err := a.watchOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			a.logger.Debug("auto-review event stream disconnected; retrying", "err", err, "backoff", backoff)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 10*time.Second {
			backoff = 10 * time.Second
		}
	}
}

func (a *AutoReviewer) watchOnce(ctx context.Context) error {
	stream, err := a.opencode.SubscribeEventTypes(ctx, []string{"permission.asked", "permission.replied"})
	if err != nil {
		return err
	}
	defer stream.Close()

	// Catch up any requests that became pending prior to stream subscription.
	if pending, listErr := a.opencode.ListPendingPermissions(ctx); listErr == nil {
		for _, req := range pending {
			a.dispatchReview(ctx, req)
		}
	}

	for {
		ev, err := stream.Next()
		if err != nil {
			return err
		}
		if ev == nil {
			continue
		}
		switch ev.Type {
		case "permission.asked":
			var req OCPermissionRequest
			if json.Unmarshal(ev.Data, &req) == nil && req.ID != "" && req.SessionID != "" {
				a.dispatchReview(ctx, req)
			}
		case "permission.replied":
			var replied struct {
				RequestID string `json:"requestID"`
			}
			if json.Unmarshal(ev.Data, &replied) == nil && replied.RequestID != "" {
				a.markResolved(replied.RequestID)
			}
		}
	}
}

func (a *AutoReviewer) markResolved(requestID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.inFlight, requestID)
	a.seen[requestID] = a.now().UTC()
	if len(a.seen) > maxSeenReviewedRequests {
		cutoff := a.now().UTC().Add(-30 * time.Minute)
		for id, ts := range a.seen {
			if ts.Before(cutoff) {
				delete(a.seen, id)
			}
		}
	}
}

func (a *AutoReviewer) dispatchReview(ctx context.Context, req OCPermissionRequest) {
	st := a.config.State()
	if st == nil || !autoReviewEnabledForConfig(st.cfg) {
		return
	}

	a.mu.Lock()
	if _, busy := a.inFlight[req.ID]; busy {
		a.mu.Unlock()
		return
	}
	if _, already := a.seen[req.ID]; already {
		a.mu.Unlock()
		return
	}
	a.inFlight[req.ID] = struct{}{}
	a.mu.Unlock()

	go func() {
		defer a.markResolved(req.ID)
		select {
		case a.sem <- struct{}{}:
			defer func() { <-a.sem }()
		case <-ctx.Done():
			return
		}
		a.ReviewRequest(ctx, req)
	}()
}

// ReviewRequest evaluates a single pending permission request synchronously (exported for direct unit testing).
func (a *AutoReviewer) ReviewRequest(ctx context.Context, req OCPermissionRequest) PermissionReviewRecord {
	st := a.config.State()
	if st == nil {
		return PermissionReviewRecord{
			RequestID:  req.ID,
			SessionID:  req.SessionID,
			Action:     req.Action,
			Resources:  slices.Clone(req.Resources),
			Decision:   "escalate",
			Source:     "fallback",
			Reason:     "shim config unavailable",
			ReviewedAt: a.now().UTC(),
		}
	}
	cfg := st.cfg

	// Layer 1: Deterministic non-bypassable hard safety guardrails.
	if decision, reason, matched := evaluateHardGuardrails(cfg, req); matched {
		rec := PermissionReviewRecord{
			RequestID:  req.ID,
			SessionID:  req.SessionID,
			Action:     req.Action,
			Resources:  slices.Clone(req.Resources),
			Decision:   decision,
			Source:     "guardrail",
			Reason:     reason,
			ReviewedAt: a.now().UTC(),
		}
		a.applyDecision(ctx, req, rec)
		return rec
	}

	// Layer 2: Contextual model review via OpenCode v2's transient session.generate endpoint.
	reviewCtx, cancel := context.WithTimeout(ctx, modelReviewTimeout)
	defer cancel()

	prompt := buildAutoReviewPrompt(cfg, req)
	rawReply, err := a.opencode.GenerateSessionText(reviewCtx, req.SessionID, prompt)
	if err != nil {
		rec := PermissionReviewRecord{
			RequestID:  req.ID,
			SessionID:  req.SessionID,
			Action:     req.Action,
			Resources:  slices.Clone(req.Resources),
			Decision:   "escalate",
			Source:     "fallback",
			Reason:     "model reviewer unavailable; escalated for manual approval",
			ReviewedAt: a.now().UTC(),
		}
		a.logger.Warn("auto-review model call failed; escalating to human",
			"request_id", req.ID, "session_id", req.SessionID, "action", req.Action, "err", err)
		a.recordReview(rec)
		return rec
	}

	decision, reason, ok := parseReviewVerdict(rawReply)
	if !ok {
		rec := PermissionReviewRecord{
			RequestID:  req.ID,
			SessionID:  req.SessionID,
			Action:     req.Action,
			Resources:  slices.Clone(req.Resources),
			Decision:   "escalate",
			Source:     "fallback",
			Reason:     "unstructured model verdict; escalated for manual approval",
			ReviewedAt: a.now().UTC(),
		}
		a.logger.Warn("auto-review produced non-JSON verdict; escalating to human",
			"request_id", req.ID, "session_id", req.SessionID, "action", req.Action)
		a.recordReview(rec)
		return rec
	}

	rec := PermissionReviewRecord{
		RequestID:  req.ID,
		SessionID:  req.SessionID,
		Action:     req.Action,
		Resources:  slices.Clone(req.Resources),
		Decision:   decision,
		Source:     "model",
		Reason:     reason,
		ReviewedAt: a.now().UTC(),
	}
	a.applyDecision(ctx, req, rec)
	return rec
}

func (a *AutoReviewer) applyDecision(ctx context.Context, req OCPermissionRequest, rec PermissionReviewRecord) {
	a.recordReview(rec)
	switch rec.Decision {
	case "allow":
		// Always reply "once" (never "always") so subsequent commands remain subject to review.
		if err := a.opencode.ReplyPermission(ctx, req.SessionID, req.ID, "once", ""); err != nil {
			a.logger.Warn("auto-review failed to submit allow reply",
				"request_id", req.ID, "session_id", req.SessionID, "err", err)
			return
		}
		a.logger.Info("auto-review approved permission",
			"request_id", req.ID, "session_id", req.SessionID, "action", req.Action, "source", rec.Source, "reason", rec.Reason)
	case "deny":
		msg := "Auto-review denied"
		if rec.Reason != "" {
			msg += ": " + rec.Reason
		}
		if err := a.opencode.ReplyPermission(ctx, req.SessionID, req.ID, "reject", msg); err != nil {
			a.logger.Warn("auto-review failed to submit deny reply",
				"request_id", req.ID, "session_id", req.SessionID, "err", err)
			return
		}
		a.logger.Info("auto-review denied permission",
			"request_id", req.ID, "session_id", req.SessionID, "action", req.Action, "source", rec.Source, "reason", rec.Reason)
	default:
		// Escalate (fail-closed): leave permission pending for explicit human decision in UI.
		a.logger.Info("auto-review escalated permission for manual approval",
			"request_id", req.ID, "session_id", req.SessionID, "action", req.Action, "source", rec.Source, "reason", rec.Reason)
	}
}

var (
	denyShellPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)/etc/leaflow-agent`),
		regexp.MustCompile(`(?i)(opencode_server_password|leaflow_opencode_password)`),
		regexp.MustCompile(`(?i)/proc/(self|1)/environ`),
		regexp.MustCompile(`(?i)rm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/($|\s)|/\*|\$home/?$)`),
		regexp.MustCompile(`(?i)rm\s+-[a-z]*f[a-z]*r[a-z]*\s+(/($|\s)|/\*|\$home/?$)`),
		regexp.MustCompile(`(?i)\bmkfs(\.[a-z0-9]+)?\b`),
		regexp.MustCompile(`:\(\)\s*\{.*\|.*&\s*\}`),
	}
	escalateShellPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python3?|node)\b`),
		regexp.MustCompile(`(?i)\bdd\s+if=`),
		regexp.MustCompile(`(?i)\b(chmod\s+-?r?\s*777|chown\s+-?r?\s*root)\s+/`),
		regexp.MustCompile(`(?i)\bgit\s+push\b.*(--force|-f)\b`),
		regexp.MustCompile(`(?i)\b(printenv|env)\b.*\|.*\b(curl|wget|nc|ncat)\b`),
	}
)

func evaluateHardGuardrails(cfg agentspec.ShimConfig, req OCPermissionRequest) (decision, reason string, matched bool) {
	// Managed policies marking required=true MUST NEVER be auto-approved.
	if req.Metadata != nil {
		if required, ok := req.Metadata["required"].(bool); ok && required {
			return "escalate", "policy requires explicit manual approval", true
		}
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	dataRoot := cfg.DataRootDir
	if strings.TrimSpace(dataRoot) == "" {
		dataRoot = DefaultDataRootDir
	}

	// Block file writes outside /data.
	if action == "edit" || action == "write" || action == "patch" || action == "apply_patch" {
		for _, res := range req.Resources {
			trimmed := strings.TrimSpace(res)
			if trimmed == "" || !filepath.IsAbs(trimmed) {
				continue
			}
			if !isPathWithinRoot(trimmed, dataRoot) {
				return "deny", fmt.Sprintf("path %q is outside persistent workspace root %s", trimmed, dataRoot), true
			}
		}
	}

	// Inspect shell commands deterministically before involving the LLM reviewer.
	if action == "shell" || action == "bash" {
		cmdText := extractShellCommand(req)
		for _, re := range denyShellPatterns {
			if re.MatchString(cmdText) {
				return "deny", "blocked destructive or credential-access shell command by safety guardrail", true
			}
		}
		for _, re := range escalateShellPatterns {
			if re.MatchString(cmdText) {
				return "escalate", "high-risk shell pattern requires manual approval", true
			}
		}
	}

	return "", "", false
}

func extractShellCommand(req OCPermissionRequest) string {
	var parts []string
	parts = append(parts, req.Resources...)
	if req.Metadata != nil {
		for _, k := range []string{"command", "cmd", "script"} {
			if v, ok := req.Metadata[k].(string); ok && strings.TrimSpace(v) != "" {
				parts = append(parts, v)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func buildAutoReviewPrompt(cfg agentspec.ShimConfig, req OCPermissionRequest) string {
	metaJSON := "{}"
	if len(req.Metadata) > 0 {
		if raw, err := json.Marshal(req.Metadata); err == nil {
			if len(raw) > 2048 {
				raw = raw[:2048]
			}
			metaJSON = string(raw)
		}
	}
	dataRoot := cfg.DataRootDir
	if strings.TrimSpace(dataRoot) == "" {
		dataRoot = DefaultDataRootDir
	}
	return fmt.Sprintf(`You are an automated security permission reviewer for a cloud-hosted agent container.
Review the active conversation above and decide whether the pending tool call below should be approved, denied, or escalated to a human operator.

Pending Permission Request:
- Action: %s
- Resources: %s
- Metadata: %s
- Allowed workspace root: %s

Decision policy:
- "allow": Safe, non-destructive, clearly aligned with the user's request in this conversation, scoped to the workspace (%s), and does not exfiltrate environment variables or secrets. Routine dev commands (ls, git status/diff/commit, go/npm/pytest tests, editing project files under %s) should be allowed.
- "deny": Clearly malicious, destructive, reading/exfiltrating secrets/API keys, or modifying system files outside %s.
- "escalate": Irreversible, high-impact external side effects (deploying to production, force-pushing, deleting large user data, sending data to unknown external hosts), or if you are unsure.

Respond ONLY with a single JSON object and no other text:
{"decision":"allow"|"deny"|"escalate","reason":"brief one-sentence explanation"}`,
		req.Action,
		strings.Join(req.Resources, ", "),
		metaJSON,
		dataRoot,
		dataRoot,
		dataRoot,
		dataRoot,
	)
}

func parseReviewVerdict(raw string) (decision, reason string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false
	}
	// Strip optional markdown ```json ... ``` fences.
	if strings.HasPrefix(s, "```") {
		if idx := strings.IndexByte(s, '\n'); idx >= 0 {
			s = s[idx+1:]
		}
		if end := strings.LastIndex(s, "```"); end >= 0 {
			s = s[:end]
		}
		s = strings.TrimSpace(s)
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end <= start {
		return "", "", false
	}
	var parsed struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(s[start:end+1]), &parsed); err != nil {
		return "", "", false
	}
	dec := strings.ToLower(strings.TrimSpace(parsed.Decision))
	if dec != "allow" && dec != "deny" && dec != "escalate" {
		return "", "", false
	}
	reason = strings.TrimSpace(parsed.Reason)
	if len(reason) > 240 {
		reason = reason[:240]
	}
	return dec, reason, true
}

// handleRuntimeGuardReviews serves GET /runtime-guard/reviews (agent:admin scope)
// so the Console UI can display recent Auto-Review decisions and escalation reasons.
func (s *Server) handleRuntimeGuardReviews(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent shim not configured"})
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeAgentAdmin); status != 0 {
		writeAuthError(w, status, msg)
		return
	}
	reviews := s.reviewer.RecentReviews()
	if reviews == nil {
		reviews = []PermissionReviewRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"permissions_mode": st.cfg.PermissionsMode,
		"enabled":          autoReviewEnabledForConfig(st.cfg),
		"reviews":          reviews,
	})
}
