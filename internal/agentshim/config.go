// Package agentshim implements the in-container Leaflow Managed Agent gateway (`leaflow-agent-shim`).
//
// It listens on :8080 inside the Agent container, terminates dual Bearer authentication
// (long-lived API keys + short-lived Ed25519 session tokens), serves A2A v1.0 discovery/RPC/SSE,
// and reverse-proxies authenticated `/opencode/*` traffic to the local OpenCode v2 server on
// 127.0.0.1:4096 with strict `/data` workspace jailing.
package agentshim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LeaflowNET/run-agent/internal/agentspec"
	"github.com/LeaflowNET/run-agent/internal/agenttoken"
)

const (
	DefaultShimConfigPath   = "/etc/leaflow-agent/shim.json"
	DefaultShimOverridePath = "/etc/opencode/.shim-override.json"
	DefaultDataRootDir      = "/data"
	DefaultWorkspaceDir     = "/data/workspace"
	DefaultSessionsRootDir  = "/data/sessions"
)

type parsedAPIKey struct {
	ID        string
	Name      string
	KeyPrefix string
	Hash      [32]byte
	Scopes    []string
	ExpiresAt int64
}

type loadedState struct {
	cfg      agentspec.ShimConfig
	verifier *agenttoken.Verifier
	keys     []parsedAPIKey
	loadedAt time.Time
}

// ConfigReloader watches /etc/leaflow-agent/shim.json and atomically swaps active API keys,
// session-token verification public key, and AgentCard metadata without restarting the process.
type ConfigReloader struct {
	path         string
	overridePath string
	logger       *slog.Logger
	state        atomic.Pointer[loadedState]

	mu        sync.Mutex
	lastPath  string
	lastMtime time.Time
	lastSize  int64
	lastHash  [32]byte
}

func NewConfigReloader(path string, logger *slog.Logger) (*ConfigReloader, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultShimConfigPath
	}
	overridePath := strings.TrimSpace(os.Getenv("LEAFLOW_AGENT_SHIM_OVERRIDE"))
	if overridePath == "" && path == DefaultShimConfigPath {
		overridePath = DefaultShimOverridePath
	}
	if logger == nil {
		logger = slog.Default()
	}
	r := &ConfigReloader{
		path:         path,
		overridePath: overridePath,
		logger:       logger,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *ConfigReloader) activePath() string {
	if r.overridePath != "" {
		if _, err := os.Stat(r.overridePath); err == nil {
			return r.overridePath
		}
	}
	return r.path
}

// NewStaticConfigReloader constructs a ConfigReloader backed by an in-memory ShimConfig (for tests).
func NewStaticConfigReloader(cfg agentspec.ShimConfig, logger *slog.Logger) (*ConfigReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	st, err := buildLoadedState(cfg)
	if err != nil {
		return nil, err
	}
	r := &ConfigReloader{logger: logger}
	r.state.Store(st)
	return r, nil
}

func (r *ConfigReloader) State() *loadedState {
	if r == nil {
		return nil
	}
	return r.state.Load()
}

func (r *ConfigReloader) Reload() error {
	if r == nil || r.path == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	srcPath := r.activePath()
	f, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open shim config %s: %w", srcPath, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat shim config %s: %w", srcPath, err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return fmt.Errorf("read shim config %s: %w", srcPath, err)
	}
	sum := sha256.Sum256(raw)
	var cfg agentspec.ShimConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse shim config %s: %w", srcPath, err)
	}
	st, err := buildLoadedState(cfg)
	if err != nil {
		return err
	}
	r.state.Store(st)
	r.lastPath = srcPath
	r.lastMtime = info.ModTime()
	r.lastSize = info.Size()
	r.lastHash = sum
	return nil
}

// StartWatching polls shim.json (and writable .shim-override.json) for changes and hot-reloads atomically.
// Invalid/partial mid-write updates are logged and ignored so the previous valid config stays active.
func (r *ConfigReloader) StartWatching(ctx context.Context, interval time.Duration) {
	if r == nil || r.path == "" {
		return
	}
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				srcPath := r.activePath()
				raw, err := os.ReadFile(srcPath)
				if err != nil {
					continue
				}
				sum := sha256.Sum256(raw)
				r.mu.Lock()
				changed := srcPath != r.lastPath || sum != r.lastHash
				r.mu.Unlock()
				if !changed {
					continue
				}
				if err := r.Reload(); err != nil {
					r.logger.Warn("shim config hot-reload skipped (keeping previous config)", "path", srcPath, "err", err)
					continue
				}
				st := r.State()
				if st != nil {
					r.logger.Info("reloaded shim config",
						"agent_id", st.cfg.AgentID,
						"generation", st.cfg.ConfigGeneration,
						"api_keys", len(st.keys),
						"card_visibility", st.cfg.CardVisibility,
					)
				}
			}
		}
	}()
}

func buildLoadedState(cfg agentspec.ShimConfig) (*loadedState, error) {
	if strings.TrimSpace(cfg.AgentID) == "" {
		return nil, fmt.Errorf("shim config missing required agent_id")
	}
	if strings.TrimSpace(cfg.DataRootDir) == "" {
		cfg.DataRootDir = DefaultDataRootDir
	}
	cfg.DataRootDir = filepath.Clean(cfg.DataRootDir)
	if strings.TrimSpace(cfg.DefaultWorkspaceDir) == "" {
		cfg.DefaultWorkspaceDir = filepath.Join(cfg.DataRootDir, "workspace")
	}
	cfg.DefaultWorkspaceDir = filepath.Clean(cfg.DefaultWorkspaceDir)
	if strings.TrimSpace(cfg.SessionsRootDir) == "" {
		cfg.SessionsRootDir = filepath.Join(cfg.DataRootDir, "sessions")
	}
	cfg.SessionsRootDir = filepath.Clean(cfg.SessionsRootDir)
	if strings.TrimSpace(cfg.CardVisibility) == "" {
		cfg.CardVisibility = "authenticated"
	}
	if strings.TrimSpace(cfg.WorkspaceMode) == "" {
		cfg.WorkspaceMode = "shared"
	}
	if strings.TrimSpace(cfg.A2AWorkspaceMode) == "" {
		cfg.A2AWorkspaceMode = "per_session"
	}

	var verifier *agenttoken.Verifier
	if pub := strings.TrimSpace(cfg.SessionTokenPubB64); pub != "" {
		v, err := agenttoken.NewVerifierFromBase64(pub)
		if err != nil {
			return nil, fmt.Errorf("invalid session_token_pub_b64: %w", err)
		}
		verifier = v
	}

	keys := make([]parsedAPIKey, 0, len(cfg.APIKeys))
	for _, k := range cfg.APIKeys {
		rawHash, err := hex.DecodeString(strings.TrimSpace(k.SHA256Hex))
		if err != nil || len(rawHash) != 32 {
			continue
		}
		var hashArr [32]byte
		copy(hashArr[:], rawHash)
		scopes := k.Scopes
		if len(scopes) == 0 {
			scopes = []string{agenttoken.ScopeA2AInvoke}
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

	return &loadedState{
		cfg:      cfg,
		verifier: verifier,
		keys:     keys,
		loadedAt: time.Now().UTC(),
	}, nil
}

// EffectiveA2AWorkspaceMode resolves "inherit" against the Agent's base workspace_mode.
func effectiveA2AWorkspaceMode(cfg agentspec.ShimConfig) string {
	mode := strings.ToLower(strings.TrimSpace(cfg.A2AWorkspaceMode))
	if mode == "" || mode == "inherit" {
		mode = strings.ToLower(strings.TrimSpace(cfg.WorkspaceMode))
	}
	if mode != "shared" {
		return "per_session"
	}
	return "shared"
}

var errConfigNotLoaded = errors.New("shim config not loaded")
