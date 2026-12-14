#!/usr/bin/env bash
set -euo pipefail

# Bootstrap persistent /data layout (idempotent across Cloud Disk re-mounts and ephemeral boots).
DATA_ROOT="${LEAFLOW_DATA_ROOT:-/data}"
AGENT_UID="${LEAFLOW_AGENT_UID:-10001}"
AGENT_GID="${LEAFLOW_AGENT_GID:-10001}"

mkdir -p \
  "${DATA_ROOT}/workspace" \
  "${DATA_ROOT}/sessions" \
  "${DATA_ROOT}/projects" \
  "${DATA_ROOT}/memory" \
  "${DATA_ROOT}/.config/opencode" \
  "${DATA_ROOT}/.local/share/opencode" \
  "${DATA_ROOT}/.local/state" \
  "${DATA_ROOT}/.cache" \
  "${DATA_ROOT}/.leaflow"

# Ensure /etc/leaflow-agent remains root-owned read-only to the unprivileged agent runtime
# so tools/shell execution cannot tamper with /etc/leaflow-agent/shim.json or opencode.json.
if [ "$(id -u)" -eq 0 ]; then
  chown -R "${AGENT_UID}:${AGENT_GID}" \
    "${DATA_ROOT}/workspace" \
    "${DATA_ROOT}/sessions" \
    "${DATA_ROOT}/projects" \
    "${DATA_ROOT}/memory" \
    "${DATA_ROOT}/.config" \
    "${DATA_ROOT}/.local" \
    "${DATA_ROOT}/.cache" \
    "${DATA_ROOT}/.leaflow" || true
  if [ -d /etc/leaflow-agent ] && [ -w /etc/leaflow-agent ]; then
    chown 0:0 /etc/leaflow-agent 2>/dev/null || true
    chmod 0755 /etc/leaflow-agent 2>/dev/null || true
    for f in /etc/leaflow-agent/*; do
      [ -e "$f" ] && [ -w "$f" ] || continue
      chown 0:0 "$f" 2>/dev/null || true
      chmod 0644 "$f" 2>/dev/null || true
    done
  fi
fi

export HOME="${DATA_ROOT}"
export XDG_CONFIG_HOME="${DATA_ROOT}/.config"
export XDG_DATA_HOME="${DATA_ROOT}/.local/share"
export XDG_CACHE_HOME="${DATA_ROOT}/.cache"
export XDG_STATE_HOME="${DATA_ROOT}/.local/state"

# Enforce managed-platform guardrails: disable auto-update and outbound catalog fetch.
export OPENCODE_DISABLE_AUTOUPDATE=1
export OPENCODE_DISABLE_MODELS_FETCH=1
export OPENCODE_DISABLE_CLAUDE_CODE_PROMPT=1

# Always generate a fresh per-boot random Basic Auth password shared strictly between loopback :4096 and shim :8080.
OPENCODE_SERVER_PASSWORD="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
export OPENCODE_SERVER_USERNAME="opencode"
export OPENCODE_SERVER_PASSWORD
export LEAFLOW_OPENCODE_PASSWORD="${OPENCODE_SERVER_PASSWORD}"
export LEAFLOW_OPENCODE_URL="http://127.0.0.1:4096"
export LEAFLOW_AGENT_LISTEN_ADDR="${LEAFLOW_AGENT_LISTEN_ADDR:-:8080}"
export LEAFLOW_AGENT_SHIM_CONFIG="/etc/leaflow-agent/shim.json"

OPENCODE_PID=""
SHIM_PID=""

stop_children() {
  # Stop shim first so ingress stops accepting new requests, then cleanly terminate runtime
  # so SQLite WAL checkpoints flush cleanly onto the /data Cloud Disk before VM release.
  if [ -n "${SHIM_PID}" ] && kill -0 "${SHIM_PID}" 2>/dev/null; then
    kill -TERM "${SHIM_PID}" 2>/dev/null || true
    wait "${SHIM_PID}" 2>/dev/null || true
  fi
  if [ -n "${OPENCODE_PID}" ] && kill -0 "${OPENCODE_PID}" 2>/dev/null; then
    kill -TERM "${OPENCODE_PID}" 2>/dev/null || true
    wait "${OPENCODE_PID}" 2>/dev/null || true
  fi
  sync || true
}

on_signal() {
  trap - TERM INT
  stop_children
  exit 0
}
trap on_signal TERM INT

cd "${DATA_ROOT}/workspace"

# Launch unmodified runtime bound strictly to loopback 127.0.0.1:4096 and shim on :8080
# under the same unprivileged UID so per-session dirs in /data/sessions are writable by the runtime
# while /etc/leaflow-agent/* remains root-owned read-only (0644).
if [ "$(id -u)" -eq 0 ] && command -v setpriv >/dev/null 2>&1; then
  setpriv --reuid="${AGENT_UID}" --regid="${AGENT_GID}" --init-groups \
    opencode serve --hostname 127.0.0.1 --port 4096 &
  OPENCODE_PID=$!
  setpriv --reuid="${AGENT_UID}" --regid="${AGENT_GID}" --init-groups \
    /usr/local/bin/leaflow-agent-shim &
  SHIM_PID=$!
else
  opencode serve --hostname 127.0.0.1 --port 4096 &
  OPENCODE_PID=$!
  /usr/local/bin/leaflow-agent-shim &
  SHIM_PID=$!
fi

# Wait for either critical process to exit; capture non-zero crash codes without aborting before flush.
EXIT_CODE=0
wait -n "${OPENCODE_PID}" "${SHIM_PID}" || EXIT_CODE=$?
trap - TERM INT
stop_children
exit "${EXIT_CODE}"
