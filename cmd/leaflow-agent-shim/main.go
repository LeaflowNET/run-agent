package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/LeaflowNET/run-agent/internal/config"
	"github.com/LeaflowNET/run-agent/internal/opencode"
	"github.com/LeaflowNET/run-agent/internal/server"
)

func main() {
	syncModelsOnce := flag.Bool("sync-models-once", false, "sync dynamic models into /etc/opencode/opencode.json and exit")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	modelSyncInterval := opencode.DefaultModelSyncInterval
	if raw := strings.TrimSpace(os.Getenv("LEAFLOW_MODEL_SYNC_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= 30*time.Second {
			modelSyncInterval = d
		}
	}
	modelSyncer := opencode.NewModelSyncer(opencode.ModelSyncOptions{
		BaseConfigPath:     envOr("LEAFLOW_OPENCODE_BASE_CONFIG", opencode.DefaultBaseConfigPath),
		OverrideConfigPath: envOr("LEAFLOW_OPENCODE_OVERRIDE_CONFIG", ""),
		ManagedConfigPath:  envOr("LEAFLOW_OPENCODE_MANAGED_CONFIG", opencode.DefaultManagedConfigPath),
		Interval:           modelSyncInterval,
		Logger:             logger,
	})
	if *syncModelsOnce {
		syncCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if _, err := modelSyncer.SyncOnce(syncCtx); err != nil {
			logger.Warn("initial model catalog sync completed with warning", "err", err)
		}
		return
	}

	listenAddr := envOr("LEAFLOW_AGENT_LISTEN_ADDR", ":8080")
	shimConfigPath := envOr("LEAFLOW_AGENT_SHIM_CONFIG", config.DefaultShimConfigPath)
	opencodeURL := envOr("LEAFLOW_OPENCODE_URL", "http://127.0.0.1:4096")
	opencodeUser := envOr("LEAFLOW_OPENCODE_USERNAME", envOr("OPENCODE_SERVER_USERNAME", "opencode"))
	opencodePass := strings.TrimSpace(os.Getenv("LEAFLOW_OPENCODE_PASSWORD"))
	if opencodePass == "" {
		opencodePass = strings.TrimSpace(os.Getenv("OPENCODE_SERVER_PASSWORD"))
	}
	statePath := strings.TrimSpace(os.Getenv("LEAFLOW_AGENT_STATE_PATH"))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Wait briefly at boot if shim.json is being materialized by the container runtime.
	var reloader *config.Reloader
	var err error
	for attempt := 0; attempt < 30; attempt++ {
		reloader, err = config.NewReloader(shimConfigPath, logger)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			os.Exit(0)
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err != nil {
		logger.Error("failed to load shim config", "path", shimConfigPath, "err", err)
		os.Exit(1)
	}

	reloader.StartWatching(ctx, time.Second)

	// Support explicit SIGHUP reload in addition to 1s file polling.
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighup:
				if rErr := reloader.Reload(); rErr != nil {
					logger.Warn("sighup shim config reload failed", "err", rErr)
				} else {
					logger.Info("reloaded shim config via SIGHUP")
				}
				if _, mErr := modelSyncer.ApplyBaseConfigUpdate(ctx); mErr != nil {
					logger.Warn("sighup opencode config sync failed", "err", mErr)
				}
			}
		}
	}()

	ocClient := opencode.NewClient(opencodeURL, opencodeUser, opencodePass)
	shimServer := server.New(server.Options{
		Config:    reloader,
		OpenCode:  ocClient,
		StatePath: statePath,
		Logger:    logger,
	})

	// Launch model-based supervised permission auto-reviewer and periodic dynamic model catalog sync.
	go shimServer.Reviewer().Run(ctx)
	go modelSyncer.Run(ctx)

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           shimServer.Routes(),
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		logger.Info("starting leaflow-agent-shim",
			"listen_addr", listenAddr,
			"shim_config", shimConfigPath,
			"opencode_url", opencodeURL,
		)
		if sErr := httpSrv.ListenAndServe(); sErr != nil && sErr != http.ErrServerClosed {
			logger.Error("leaflow-agent-shim exited with error", "err", sErr)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down leaflow-agent-shim")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	shimServer.Close()
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
