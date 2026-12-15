# Leaflow Run Managed Agent — OpenCode Harness (`run-agent`)

Open-source OpenCode Harness container image and in-container gateway (`leaflow-agent-shim`) powering **Leaflow Run Managed Agents**.

Published to GitHub Container Registry:

```
ghcr.io/leaflownet/run-agent:latest
```

## Architecture

Each Managed Agent runs in an isolated container with two cooperating unprivileged processes (`agent` UID `10001` & `shim` UID `10002`) supervised by `tini`:

1. **OpenCode Harness (`@opencode/cli` v2)** bound strictly to loopback `127.0.0.1:4096` with an ephemeral per-boot Basic Auth password.
2. **`leaflow-agent-shim`** listening on `:8080`, providing:
   - **Dual Offline Bearer Authentication**: long-lived Agent API Keys (`lfag_*`, SHA-256 verified against hot-reloaded `/etc/leaflow-agent/shim.json`) and short-lived Ed25519 session tokens minted by the Leaflow control plane (container only holds the Ed25519 public key).
   - **A2A v1.0 Protocol**: `/.well-known/agent-card.json`, `/a2a` (JSON-RPC 2.0), and `/v1/*` REST bindings with persistent `/data/.leaflow/a2a_state.json`, real-time `SubscribeToTask` SSE catch-up, SSRF-hardened webhook push notifications, and `TASK_STATE_INPUT_REQUIRED` permission escalation/resume.
   - **Authenticated OpenCode Harness Proxy (`/harness/*`, `/opencode/*`)**: streams OpenCode v2 HTTP/SSE endpoints while stripping cross-site browser CSRF headers for authenticated callers, enforcing a strict `/data` workspace jail (including symlink escape & traversal defense), and blocking config mutation.
   - **Supervised Model Auto-Review Guard (`/harness-guard/reviews`)**: in `supervised` mode, watches `permission.asked` events, enforces deterministic hard safety guardrails (blocking credential theft or edits outside `/data`), and evaluates ambiguous tool calls against the live session context via OpenCode v2's transient `POST /api/session/{id}/generate` endpoint — auto-approving safe commands (`once`), denying malicious ones, and failing closed by escalating risky actions to human approval in the Console UI.

## Repository Layout

```
cmd/
└── leaflow-agent-shim/   # Gateway binary entrypoint & signal/reload wiring
internal/
├── a2a/                  # A2A v1.0 (+ v0.3) protocol: AgentCard, RPC/REST, task runtime, push webhooks, store
├── auth/                 # Ed25519 session tokens, API key verification & caller identity
├── config/               # ShimConfig schema, hot-reloader & symlink-safe path jail helpers
├── guard/                # Supervised permission auto-reviewer & deterministic hard guardrails
├── harness/              # Jailed /harness/* & /opencode/* reverse proxy to local OpenCode
├── opencode/             # Loopback OpenCode v2 client, shared SSE EventHub & dynamic model sync
└── server/               # Top-level HTTP router, /healthz & CORS middleware
```

## Customizing Your Own Agent Image

Extend the official base image to bundle your own toolchains (Go, Rust, CUDA, internal CLIs, etc.) while keeping full A2A v1.0, Console Chat, and Auto-Review compatibility:

```dockerfile
FROM ghcr.io/leaflownet/run-agent:latest

USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      postgresql-client \
    && rm -rf /var/lib/apt/lists/*
```

> Do not override `ENTRYPOINT` unless you launch both `opencode serve --hostname 127.0.0.1 --port 4096` and `/usr/local/bin/leaflow-agent-shim`.

## Development & Testing

```bash
go test -race ./...
docker build --platform linux/amd64 -t leaflow-run-agent:dev .
```

## License

[MIT](LICENSE)
