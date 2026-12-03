#!/usr/bin/env bash
# Atlas SOC Platform — Clean Shutdown
#
# Stops all Python services and pipeline workers.
# Docker containers and Ollama are left running (they're shared services).
# Pass --all to also stop Docker containers and Ollama.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
ATLAS_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
COMPOSE_FILE="$ATLAS_ROOT/docker-compose.yml"
PID_DIR="/tmp/atlas_pids"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'
BOLD='\033[1m'; NC='\033[0m'

ok()  { echo -e "${GREEN}[  OK  ]${NC} $*"; }
log() { echo -e "${CYAN}[ATLAS]${NC} $*"; }

stop_pid() {
    local name="$1"
    local pidfile="$PID_DIR/${name}.pid"
    if [[ -f "$pidfile" ]]; then
        local pid
        pid="$(cat "$pidfile")"
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null && ok "Stopped $name (PID $pid)"
        fi
        rm -f "$pidfile"
    fi
}

kill_by_pattern() {
    local pattern="$1" label="$2"
    local pids
    pids=$(pgrep -f "$pattern" 2>/dev/null || true)
    if [[ -n "$pids" ]]; then
        echo "$pids" | xargs kill 2>/dev/null || true
        ok "Stopped $label"
    fi
}

echo ""
echo -e "${BOLD}${CYAN}── Stopping Atlas SOC Platform ──────────────────────${NC}"
echo ""

log "Stopping Python API services..."
stop_pid "atlas_backend"
stop_pid "bridge"
stop_pid "kb_control"
kill_by_pattern "callbackWrapper" "Atlas backend + UI (any)"
kill_by_pattern "bridge-neo4j"   "Neo4j bridge (any)"
kill_by_pattern "atlas_kb"       "Knowledge Control UI (any)"

log "Stopping pipeline workers..."
for w in c1 c2 c3 c4 c5 suricata_consumer; do
    stop_pid "$w"
done
kill_by_pattern "intelbroker-graph/c[1-5]" "graph pipeline workers (any)"
kill_by_pattern "suricata.consumer"        "suricata consumer (any)"

if [[ "${1:-}" == "--all" ]]; then
    log "Stopping Ollama..."
    kill_by_pattern "ollama serve" "Ollama"
    stop_pid "ollama"

    log "Stopping Docker containers..."
    docker compose -f "$COMPOSE_FILE" down 2>/dev/null \
        && ok "Docker containers stopped" \
        || echo -e "${YELLOW}[ WARN ]${NC} docker compose down failed or containers already stopped"
fi

echo ""
ok "Atlas shutdown complete."
if [[ "${1:-}" != "--all" ]]; then
    echo -e "  (Docker + Ollama still running — use ${BOLD}--all${NC} to stop them too)"
fi
echo ""
