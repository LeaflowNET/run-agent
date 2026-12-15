package config

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
)

// ErrNotLoaded is returned when shim.json has not yet been loaded.
var ErrNotLoaded = errors.New("shim config not loaded")

// Snapshot holds an immutable validated ShimConfig loaded at a point in time.
type Snapshot struct {
	Config   ShimConfig
	LoadedAt time.Time
}

// Reloader watches /etc/leaflow-agent/shim.json (and optional writable .shim-override.json)
// and atomically swaps active configuration without restarting the process.
type Reloader struct {
	path         string
	overridePath string
	logger       *slog.Logger
	state        atomic.Pointer[Snapshot]

	mu        sync.Mutex
	lastPath  string
	lastMtime time.Time
	lastSize  int64
	lastHash  [32]byte
}

func NewReloader(path string, logger *slog.Logger) (*Reloader, error) {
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
	r := &Reloader{
		path:         path,
		overridePath: overridePath,
		logger:       logger,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// NewStaticReloader constructs a Reloader backed by an in-memory ShimConfig (for tests).
func NewStaticReloader(cfg ShimConfig, logger *slog.Logger) (*Reloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	snap, err := normalizeSnapshot(cfg)
	if err != nil {
		return nil, err
	}
	r := &Reloader{logger: logger}
	r.state.Store(snap)
	return r, nil
}

func (r *Reloader) activePath() string {
	if r.overridePath != "" {
		if _, err := os.Stat(r.overridePath); err == nil {
			return r.overridePath
		}
	}
	return r.path
}

// Snapshot returns the currently active immutable configuration snapshot, or nil if unavailable.
func (r *Reloader) Snapshot() *Snapshot {
	if r == nil {
		return nil
	}
	return r.state.Load()
}

// Reload reads, validates, and atomically publishes the latest shim.json on disk.
func (r *Reloader) Reload() error {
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
	var cfg ShimConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse shim config %s: %w", srcPath, err)
	}
	snap, err := normalizeSnapshot(cfg)
	if err != nil {
		return err
	}
	r.state.Store(snap)
	r.lastPath = srcPath
	r.lastMtime = info.ModTime()
	r.lastSize = info.Size()
	r.lastHash = sum
	return nil
}

// StartWatching polls shim.json (and writable .shim-override.json) for changes and hot-reloads atomically.
// Invalid/partial mid-write updates are logged and ignored so the previous valid config stays active.
func (r *Reloader) StartWatching(ctx context.Context, interval time.Duration) {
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
				if snap := r.Snapshot(); snap != nil {
					r.logger.Info("reloaded shim config",
						"agent_id", snap.Config.AgentID,
						"generation", snap.Config.ConfigGeneration,
						"api_keys", len(snap.Config.APIKeys),
						"card_visibility", snap.Config.CardVisibility,
					)
				}
			}
		}
	}()
}

func normalizeSnapshot(cfg ShimConfig) (*Snapshot, error) {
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
	if pub := strings.TrimSpace(cfg.SessionTokenPubB64); pub != "" {
		raw, err := decodePubKeyBase64(pub)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("invalid session_token_pub_b64: expected 32-byte ed25519 public key")
		}
	}

	return &Snapshot{
		Config:   cfg,
		LoadedAt: time.Now().UTC(),
	}, nil
}

func decodePubKeyBase64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}
