// Package server wires together the Leaflow Managed Agent gateway HTTP surface:
// /healthz, A2A v1.0 protocol endpoints, jailed /harness/* OpenCode proxy,
// supervised Auto-Review audit endpoint, and CORS middleware.
package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/LeaflowNET/run-agent/internal/a2a"
	"github.com/LeaflowNET/run-agent/internal/auth"
	"github.com/LeaflowNET/run-agent/internal/config"
	"github.com/LeaflowNET/run-agent/internal/guard"
	"github.com/LeaflowNET/run-agent/internal/harness"
	"github.com/LeaflowNET/run-agent/internal/opencode"
)

type Options struct {
	Config            *config.Reloader
	OpenCode          *opencode.Client
	Reviewer          *guard.AutoReviewer
	StatePath         string
	Logger            *slog.Logger
	Clock             func() time.Time
	EventHubIdleGrace time.Duration
	PushOptions       *a2a.PushDispatcherOptions
}

// Server serves A2A v1.0, OpenCode v2 reverse proxy, Auto-Review audit endpoint, and /healthz on :8080.
type Server struct {
	config   *config.Reloader
	auth     *auth.Authenticator
	opencode *opencode.Client
	reviewer *guard.AutoReviewer
	a2a      *a2a.Handler
	harness  *harness.Proxy
	logger   *slog.Logger
}

func New(opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	authenticator := auth.NewAuthenticator(opts.Config, opts.Clock)

	reviewer := opts.Reviewer
	if reviewer == nil && opts.Config != nil && opts.OpenCode != nil {
		reviewer = guard.NewAutoReviewer(opts.Config, opts.OpenCode, logger)
	}

	a2aHandler := a2a.NewHandler(a2a.HandlerOptions{
		Config:            opts.Config,
		Auth:              authenticator,
		OpenCode:          opts.OpenCode,
		StatePath:         opts.StatePath,
		Logger:            logger,
		Clock:             opts.Clock,
		EventHubIdleGrace: opts.EventHubIdleGrace,
		PushOptions:       opts.PushOptions,
	})

	harnessProxy := harness.NewProxy(opts.Config, authenticator, opts.OpenCode)

	srv := &Server{
		config:   opts.Config,
		auth:     authenticator,
		opencode: opts.OpenCode,
		reviewer: reviewer,
		a2a:      a2aHandler,
		harness:  harnessProxy,
		logger:   logger,
	}

	if srv.reviewer != nil {
		srv.reviewer.SetEscalationHandler(srv.handlePermissionEscalated)
	}
	return srv
}

// Close shuts down the shared OpenCode SSE hub, cancels active task runners, and drains webhook workers.
func (s *Server) Close() {
	if s == nil {
		return
	}
	if s.a2a != nil {
		s.a2a.Close()
	}
}

// Reviewer returns the server's AutoReviewer instance for launching its background watcher loop.
func (s *Server) Reviewer() *guard.AutoReviewer {
	return s.reviewer
}

func (s *Server) handlePermissionEscalated(req opencode.PermissionRequest, rec guard.ReviewRecord) {
	if s == nil || s.a2a == nil {
		return
	}
	if s.a2a.PauseForPermission(req, rec.Reason, rec.Source) {
		s.logger.Info("paused A2A task awaiting permission approval",
			"request_id", req.ID, "session_id", req.SessionID, "action", req.Action, "source", rec.Source)
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// Health / Readiness probe (used by Leaflow Run startup/readiness/liveness probes).
	mux.HandleFunc("GET /healthz", s.handleHealthz)

	// A2A v1.0 (+ v0.3 legacy) Discovery, JSON-RPC 2.0, and HTTP+JSON REST bindings.
	s.a2a.RegisterRoutes(mux)

	// Supervised Auto-Review audit endpoint (agent:admin scope).
	mux.HandleFunc("GET /harness-guard/reviews", s.handleHarnessGuardReviews)

	// Authenticated OpenCode Harness HTTP + SSE passthrough (agent:admin scope).
	mux.Handle("/harness/", s.harness)
	mux.Handle("/harness", s.harness)
	mux.Handle("/opencode/", s.harness)
	mux.Handle("/opencode", s.harness)

	return corsMiddleware(mux)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	snap := s.config.Snapshot()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "not_ready",
			"error":  config.ErrNotLoaded.Error(),
		})
		return
	}
	if s.opencode != nil {
		if err := s.opencode.HealthCheck(r.Context()); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status":   "starting",
				"agent_id": snap.Config.AgentID,
				"error":    err.Error(),
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"service":    "leaflow-agent-shim",
		"agent_id":   snap.Config.AgentID,
		"slug":       snap.Config.Slug,
		"generation": snap.Config.ConfigGeneration,
	})
}

func (s *Server) handleHarnessGuardReviews(w http.ResponseWriter, r *http.Request) {
	snap := s.config.Snapshot()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent shim not configured"})
		return
	}
	if _, status, msg := s.auth.Authenticate(r, auth.ScopeAgentAdmin); status != 0 {
		s.auth.WriteError(w, r, status, msg)
		return
	}
	reviews := s.reviewer.RecentReviews()
	if reviews == nil {
		reviews = []guard.ReviewRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"permissions_mode": snap.Config.PermissionsMode,
		"enabled":          config.AutoReviewEnabled(snap.Config),
		"reviews":          reviews,
	})
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, X-API-Key, Content-Type, Accept, A2A-Version, A2A-Extensions, X-Agent-Directory, X-Workspace-Directory")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
