#!/usr/bin/env bash
set -euo pipefail

# Bootstrap minimal persistent /data runtime layout (idempotent across Cloud Disk re-mounts and ephemeral boots).
DATA_ROOT="${LEAFLOW_DATA_ROOT:-/data}"
AGENT_UID="${LEAFLOW_AGENT_UID:-10001}"
AGENT_GID="${LEAFLOW_AGENT_GID:-10001}"
SHIM_UID="${LEAFLOW_SHIM_UID:-10002}"

mkdir -p \
  "${DATA_ROOT}/workspace" \
  "${DATA_ROOT}/sessions" \
  "${DATA_ROOT}/.config/opencode" \
  "${DATA_ROOT}/.local/share/opencode" \
  "${DATA_ROOT}/.local/state" \
  "${DATA_ROOT}/.cache" \
  "${DATA_ROOT}/.leaflow" \
  /etc/opencode

# Enforce process & config privilege separation before dropping root:
# - /etc/opencode/opencode.json is OpenCode v2's highest-precedence managedSettings path (root:root 0644).
#   If a legacy pod mounted /etc/leaflow-agent/opencode.json instead, promote it into /etc/opencode/opencode.json.
# - OpenCode runtime runs as AGENT_UID (10001), while leaflow-agent-shim runs as a separate SHIM_UID (10002)
#   so shell tools under UID 10001 cannot read /proc/<shim_pid>/environ or tamper with /data/.leaflow state.
if [ "$(id -u)" -eq 0 ]; then
  if [ ! -e /etc/opencode/opencode.json ] && [ -f /etc/leaflow-agent/opencode.json ]; then
    cp /etc/leaflow-agent/opencode.json /etc/opencode/opencode.json 2>/dev/null || true
  fi
  for cfgdir in /etc/leaflow-agent /etc/opencode; do
    if [ -d "${cfgdir}" ] && [ -w "${cfgdir}" ]; then
      chown 0:0 "${cfgdir}" 2>/dev/null || true
      chmod 0755 "${cfgdir}" 2>/dev/null || true
      for f in "${cfgdir}"/*; do
        [ -e "$f" ] && [ -w "$f" ] || continue
        chown 0:0 "$f" 2>/dev/null || true
        chmod 0644 "$f" 2>/dev/null || true
      done
    fi
  done

  chown -R "${AGENT_UID}:${AGENT_GID}" \
    "${DATA_ROOT}/workspace" \
    "${DATA_ROOT}/sessions" \
    "${DATA_ROOT}/.config" \
    "${DATA_ROOT}/.local" \
    "${DATA_ROOT}/.cache" || true
  # Group-writable /data/sessions lets shim (UID 10002, GID 10001) create per-session dirs writable by agent (10001).
  chmod 0775 "${DATA_ROOT}/sessions" 2>/dev/null || true
  # Keep /data/.leaflow owned by SHIM_UID (mode 0750) so agent tools cannot corrupt A2A state.
  chown -R "${SHIM_UID}:${AGENT_GID}" "${DATA_ROOT}/.leaflow" 2>/dev/null || true
  chmod 0750 "${DATA_ROOT}/.leaflow" 2>/dev/null || true
fi

export HOME="${DATA_ROOT}"
export XDG_CONFIG_HOME="${DATA_ROOT}/.config"
export XDG_DATA_HOME="${DATA_ROOT}/.local/share"
export XDG_CACHE_HOME="${DATA_ROOT}/.cache"
export XDG_STATE_HOME="${DATA_ROOT}/.local/state"

# Enforce managed-platform guardrails: disable auto-update, outbound catalog fetch, and workspace config overrides.
export OPENCODE_DISABLE_AUTOUPDATE=1
export OPENCODE_DISABLE_MODELS_FETCH=1
export OPENCODE_DISABLE_CLAUDE_CODE_PROMPT=1
export OPENCODE_DISABLE_PROJECT_CONFIG=1
unset OPENCODE_CONFIG || true
unset OPENCODE_CONFIG_DIR || true

# Generate a fresh per-boot random Basic Auth password shared strictly between loopback :4096 and shim :8080.
# Keep it strictly scoped to each process's own invocation environment (never exported globally).
LOOPBACK_PASSWORD="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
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

# Launch unmodified runtime bound strictly to loopback 127.0.0.1:4096 under AGENT_UID (10001)
# and leaflow-agent-shim on :8080 under distinct SHIM_UID (10002) with isolated credentials.
if [ "$(id -u)" -eq 0 ] && command -v setpriv >/dev/null 2>&1; then
  env -u LEAFLOW_OPENCODE_PASSWORD \
    OPENCODE_SERVER_USERNAME="opencode" \
    OPENCODE_SERVER_PASSWORD="${LOOPBACK_PASSWORD}" \
    setpriv --reuid="${AGENT_UID}" --regid="${AGENT_GID}" --init-groups \
    opencode serve --hostname 127.0.0.1 --port 4096 &
  OPENCODE_PID=$!

  env -u OPENCODE_SERVER_PASSWORD \
    OPENCODE_SERVER_USERNAME="opencode" \
    LEAFLOW_OPENCODE_PASSWORD="${LOOPBACK_PASSWORD}" \
    setpriv --reuid="${SHIM_UID}" --regid="${AGENT_GID}" --clear-groups \
    /usr/local/bin/leaflow-agent-shim &
  SHIM_PID=$!
else
  env -u LEAFLOW_OPENCODE_PASSWORD \
    OPENCODE_SERVER_USERNAME="opencode" \
    OPENCODE_SERVER_PASSWORD="${LOOPBACK_PASSWORD}" \
    opencode serve --hostname 127.0.0.1 --port 4096 &
  OPENCODE_PID=$!

  env -u OPENCODE_SERVER_PASSWORD \
    OPENCODE_SERVER_USERNAME="opencode" \
    LEAFLOW_OPENCODE_PASSWORD="${LOOPBACK_PASSWORD}" \
    /usr/local/bin/leaflow-agent-shim &
  SHIM_PID=$!
fi
unset LOOPBACK_PASSWORD

# Wait for either critical process to exit; capture non-zero crash codes without aborting before flush.
EXIT_CODE=0
wait -n "${OPENCODE_PID}" "${SHIM_PID}" || EXIT_CODE=$?
trap - TERM INT
stop_children
exit "${EXIT_CODE}"
