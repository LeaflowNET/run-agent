package agentshim

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type ServerOptions struct {
	Config            *ConfigReloader
	OpenCode          *OpenCodeClient
	Reviewer          *AutoReviewer
	StatePath         string
	Logger            *slog.Logger
	Clock             func() time.Time
	EventHubIdleGrace time.Duration
	PushOptions       *PushDispatcherOptions
}

type ctxLockEntry struct {
	sem  chan struct{}
	refs int
}

// Server serves A2A v1.0, OpenCode v2 reverse proxy, Auto-Review audit endpoint, and /healthz on :8080 inside the Agent container.
type Server struct {
	config     *ConfigReloader
	opencode   *OpenCodeClient
	reviewer   *AutoReviewer
	state      *A2AStateStore
	push       *PushDispatcher
	runtime    *TaskRuntime
	logger     *slog.Logger
	clock      func() time.Time
	ctxLocksMu sync.Mutex
	ctxLocks   map[string]*ctxLockEntry
}

func NewServer(opts ServerOptions) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	statePath := strings.TrimSpace(opts.StatePath)
	if statePath == "" && opts.Config != nil && opts.Config.State() != nil {
		statePath = filepath.Join(opts.Config.State().cfg.DataRootDir, ".leaflow", "a2a_state.json")
	}
	reviewer := opts.Reviewer
	if reviewer == nil && opts.Config != nil && opts.OpenCode != nil {
		reviewer = NewAutoReviewer(opts.Config, opts.OpenCode, logger)
	}
	pushOpts := PushDispatcherOptions{Logger: logger}
	if opts.PushOptions != nil {
		pushOpts = *opts.PushOptions
		if pushOpts.Logger == nil {
			pushOpts.Logger = logger
		}
	}
	srv := &Server{
		config:   opts.Config,
		opencode: opts.OpenCode,
		reviewer: reviewer,
		state:    NewA2AStateStore(statePath),
		push:     NewPushDispatcher(pushOpts),
		logger:   logger,
		clock:    opts.Clock,
		ctxLocks: make(map[string]*ctxLockEntry),
	}
	srv.runtime = NewTaskRuntime(srv, opts.EventHubIdleGrace)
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
	if s.runtime != nil {
		s.runtime.Close()
	}
	if s.push != nil {
		s.push.Close()
	}
}

func (s *Server) handlePermissionEscalated(req OCPermissionRequest, rec PermissionReviewRecord) {
	if s == nil || s.runtime == nil {
		return
	}
	if s.runtime.PauseForPermission(req, rec.Reason, rec.Source) {
		s.logger.Info("paused A2A task awaiting permission approval",
			"request_id", req.ID, "session_id", req.SessionID, "action", req.Action, "source", rec.Source)
	}
}

func (s *Server) notifyPush(task *A2ATask) {
	if s == nil || s.push == nil || s.state == nil || task == nil {
		return
	}
	configs := s.state.SnapshotPushConfigs(task.ID)
	if len(configs) == 0 {
		return
	}
	s.push.Enqueue(task, configs)
}

// Reviewer returns the server's AutoReviewer instance for launching its background watcher loop.
func (s *Server) Reviewer() *AutoReviewer {
	return s.reviewer
}

// lockContext acquires a per-contextId mutual exclusion semaphore respecting ctx cancellation
// and automatically evicts idle entries when no waiters remain (preventing unbounded map growth).
func (s *Server) lockContext(ctx context.Context, contextID string) (func(), error) {
	s.ctxLocksMu.Lock()
	entry, ok := s.ctxLocks[contextID]
	if !ok {
		entry = &ctxLockEntry{sem: make(chan struct{}, 1)}
		s.ctxLocks[contextID] = entry
	}
	entry.refs++
	s.ctxLocksMu.Unlock()

	releaseRef := func() {
		s.ctxLocksMu.Lock()
		entry.refs--
		if entry.refs <= 0 && s.ctxLocks[contextID] == entry {
			delete(s.ctxLocks, contextID)
		}
		s.ctxLocksMu.Unlock()
	}

	select {
	case entry.sem <- struct{}{}:
		return func() {
			<-entry.sem
			releaseRef()
		}, nil
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// Health / Readiness probe (used by Leaflow Run startup/readiness/liveness probes).
	mux.HandleFunc("GET /healthz", s.handleHealthz)

	// A2A v1.0 Discovery & RFC 9728 OAuth 2.0 Protected Resource Metadata.
	mux.HandleFunc("GET /.well-known/agent-card.json", s.handleAgentCard)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleOAuthProtectedResource)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/{rest...}", s.handleOAuthProtectedResource)
	mux.HandleFunc("GET /v1/extendedAgentCard", s.handleExtendedAgentCard)
	mux.HandleFunc("GET /a2a/extended-card", s.handleExtendedAgentCard)

	// A2A v1.0 JSON-RPC 2.0 endpoint.
	mux.HandleFunc("POST /a2a", s.handleA2ARPC)

	// A2A v1.0 HTTP+JSON REST bindings.
	mux.HandleFunc("POST /v1/message:send", s.handleA2ARESTSend)
	mux.HandleFunc("POST /v1/message:stream", s.handleA2ARESTStream)
	mux.HandleFunc("GET /v1/tasks", s.handleA2ARESTListTasks)
	mux.HandleFunc("GET /v1/tasks/{task_id}", s.handleA2ARESTGetTask)
	mux.HandleFunc("POST /v1/tasks/{task_id}", s.handleA2ARESTTaskAction)
	mux.HandleFunc("POST /v1/tasks/{task_id}/pushNotificationConfigs", s.handleA2ARESTCreatePushConfig)
	mux.HandleFunc("GET /v1/tasks/{task_id}/pushNotificationConfigs", s.handleA2ARESTListPushConfigs)
	mux.HandleFunc("GET /v1/tasks/{task_id}/pushNotificationConfigs/{config_id}", s.handleA2ARESTGetPushConfig)
	mux.HandleFunc("DELETE /v1/tasks/{task_id}/pushNotificationConfigs/{config_id}", s.handleA2ARESTDeletePushConfig)

	// Authenticated OpenCode Harness HTTP + SSE passthrough (requires agent:admin scope).
	// Exposed under /harness/* (canonical OpenCode harness endpoint) and /opencode/* (direct OpenCode alias).
	mux.HandleFunc("GET /harness-guard/reviews", s.handleHarnessGuardReviews)
	mux.HandleFunc("/harness/", s.handleHarnessProxy)
	mux.HandleFunc("/harness", s.handleHarnessProxy)
	mux.HandleFunc("/opencode/", s.handleHarnessProxy)
	mux.HandleFunc("/opencode", s.handleHarnessProxy)

	return corsMiddleware(mux)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "not_ready",
			"error":  errConfigNotLoaded.Error(),
		})
		return
	}
	if s.opencode != nil {
		if err := s.opencode.HealthCheck(r.Context()); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status":   "starting",
				"agent_id": st.cfg.AgentID,
				"error":    err.Error(),
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"service":    "leaflow-agent-shim",
		"agent_id":   st.cfg.AgentID,
		"slug":       st.cfg.Slug,
		"generation": st.cfg.ConfigGeneration,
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
