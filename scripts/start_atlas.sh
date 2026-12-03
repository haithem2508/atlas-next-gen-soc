#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# Atlas SOC Platform — Full Stack Startup Script
#
# Phases:
#   0. Preflight — required binaries + Python dependencies + .env sanity
#   1. Docker    — Neo4j, Qdrant, RabbitMQ  (via docker-compose.yml)
#   2. Ollama    — serve + pull qwen3:8b + GPU warm-up
#   3. APIs      — Atlas backend + AI-UI (5500) · Neo4j bridge (8000) · Knowledge Control (8001)
#   4. Pipeline  — c1 → c2 / c3 → c4 / c5 consumers  +  Suricata consumer
#   5. Status    — live port health table
#
# Usage:
#   bash start_atlas.sh [--deps] [--skip-deps] [--deps-only] [-h|--help]
#     --deps        Force (re)install of Python dependencies before starting.
#     --skip-deps   Never touch dependencies (fastest restart).
#     --deps-only   Install dependencies and exit (no services started).
#   Default: auto-install only if core Python packages are missing.
#
# PIDs  → /tmp/atlas_pids/
# Logs  → /tmp/atlas_logs/
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

# ── CLI flags ────────────────────────────────────────────────────────────────────
DEPS_MODE="auto"   # auto | force | skip | only
for arg in "$@"; do
    case "$arg" in
        --deps)      DEPS_MODE="force" ;;
        --skip-deps) DEPS_MODE="skip"  ;;
        --deps-only) DEPS_MODE="only"  ;;
        -h|--help)
            sed -n '2,18p' "$(readlink -f "${BASH_SOURCE[0]}")" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "Unknown option: $arg  (try --help)"; exit 1 ;;
    esac
done

# ── Paths ──────────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
ATLAS_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BACKEND_DIR="$ATLAS_ROOT/services/analyst"
AI_UI_DIR="$ATLAS_ROOT/interfaces/dashboard"
KB_CONTROL_DIR="$ATLAS_ROOT/interfaces/knowledge-control"
RE_SERVICE_DIR="$ATLAS_ROOT/services/static-analysis"
GRAPH_DIR="$ATLAS_ROOT/services/graph-ingestion"

# Ghidra deep-static-analysis toolchain (Phase 2 of the RE module).
export GHIDRA_HOME="${GHIDRA_HOME:-/opt/ghidra}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk}"
COMPOSE_FILE="$ATLAS_ROOT/docker-compose.yml"

LOG_DIR="/tmp/atlas_logs"
PID_DIR="/tmp/atlas_pids"
OLLAMA_MODEL="qwen3:8b"

# Dependency manifests.
REQ_FILE="$ATLAS_ROOT/requirements.txt"
RE_REQ_FILE="$RE_SERVICE_DIR/requirements.txt"
ENV_FILE="$BACKEND_DIR/AtlasTooling/.env"

mkdir -p "$LOG_DIR" "$PID_DIR"

# ── Colours ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'

log()  { echo -e "${CYAN}[ATLAS]${NC} $*"; }
ok()   { echo -e "${GREEN}[  OK  ]${NC} $*"; }
warn() { echo -e "${YELLOW}[ WARN ]${NC} $*"; }
fail() { echo -e "${RED}[ FAIL ]${NC} $*"; exit 1; }
hdr()  { echo -e "\n${BOLD}${CYAN}── $* ──────────────────────────────────────────────${NC}"; }

# ── Helpers ────────────────────────────────────────────────────────────────────

wait_for_port() {
    local name="$1" port="$2" timeout="${3:-45}"
    local elapsed=0
    while ! ss -tlnp 2>/dev/null | grep -q ":$port "; do
        if (( elapsed >= timeout )); then
            fail "$name did not open port $port within ${timeout}s — check $LOG_DIR/"
        fi
        sleep 1
        elapsed=$(( elapsed + 1 ))   # avoid (( n++ )) == 0 triggering set -e
    done
    ok "$name  ←  :$port"
}

port_open() { ss -tlnp 2>/dev/null | grep -q ":$1 "; }

# Resolve a working pip invocation (pip3 / pip / python3 -m pip).
detect_pip() {
    if python3 -m pip --version &>/dev/null; then PIP=(python3 -m pip)
    elif command -v pip3 &>/dev/null;            then PIP=(pip3)
    elif command -v pip  &>/dev/null;            then PIP=(pip)
    else return 1; fi
}

# True if every package name passed can be imported by python3.
py_has() {
    python3 - "$@" <<'PY' &>/dev/null
import importlib.util, sys
sys.exit(0 if all(importlib.util.find_spec(m) for m in sys.argv[1:]) else 1)
PY
}

# Install all Python dependencies (root requirements + RE service + extras).
install_deps() {
    detect_pip || fail "pip not found — install python3-pip and re-run"
    log "Using pip: ${PIP[*]}"
    if [[ -f "$REQ_FILE" ]]; then
        log "Installing $REQ_FILE ..."
        "${PIP[@]}" install -q -r "$REQ_FILE" \
            > "$LOG_DIR/pip_install.log" 2>&1 \
            || fail "pip install (requirements.txt) failed — see $LOG_DIR/pip_install.log"
    else
        warn "requirements.txt not found at $REQ_FILE — skipping"
    fi
    if [[ -f "$RE_REQ_FILE" ]]; then
        log "Installing RE-service deps ($RE_REQ_FILE) ..."
        "${PIP[@]}" install -q -r "$RE_REQ_FILE" \
            >> "$LOG_DIR/pip_install.log" 2>&1 \
            || warn "RE-service pip install failed — triage may be limited (see $LOG_DIR/pip_install.log)"
    fi
    ok "Python dependencies installed"
}

save_pid() { echo "$2" > "$PID_DIR/$1.pid"; }

# Start a Python background service; skip if port is already bound.
# Usage: start_python <pid-name> <log-name> <port> <workdir> <cmd...>
start_python() {
    local pidname="$1" logname="$2" port="$3" workdir="$4"
    shift 4
    if port_open "$port"; then
        ok "$logname already running on :$port  (skipping)"
        return
    fi
    (
        cd "$workdir"
        nohup "$@" > "$LOG_DIR/${logname}.log" 2>&1 &
        save_pid "$pidname" $!
    )
    wait_for_port "$logname" "$port" 60
}

# Start a pipeline consumer; skip if already running.
# Usage: start_consumer <pid-name> <script> <log-name>
start_consumer() {
    local pidname="$1" script="$2" logname="$3"
    if pgrep -f "python3.*$script" > /dev/null 2>&1; then
        ok "$script already running  (skipping)"
        return
    fi
    (
        cd "$GRAPH_DIR"
        PYTHONUNBUFFERED=1 nohup python3 "$script" > "$LOG_DIR/${logname}.log" 2>&1 &
        save_pid "$pidname" $!
    )
    ok "Started $script  (PID $(cat "$PID_DIR/${pidname}.pid" 2>/dev/null || echo '?'))"
}

# ── Banner ─────────────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${CYAN}"
echo "  ░█████╗░████████╗██╗      █████╗░░██████╗"
echo "  ██╔══██╗╚══██╔══╝██║     ██╔══██╗██╔════╝"
echo "  ███████║   ██║   ██║     ███████║╚█████╗░"
echo "  ██╔══██║   ██║   ██║     ██╔══██║░╚═══██╗"
echo "  ██║  ██║   ██║   ███████╗██║  ██║██████╔╝"
echo "  ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═════╝"
echo -e "${NC}${DIM}  SOC Intelligence Platform — Full Stack Startup${NC}"
echo ""

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 0 — Preflight (binaries, Python deps, .env)
# ═══════════════════════════════════════════════════════════════════════════════
hdr "PHASE 0 — Preflight"

# Required binaries — collect everything missing and report once.
MISSING=()
for bin in docker python3 curl ss; do
    command -v "$bin" &>/dev/null || MISSING+=("$bin")
done
# Ollama is required but gets its own install hint elsewhere; flag it here too.
command -v ollama &>/dev/null || MISSING+=("ollama (https://ollama.ai)")
if (( ${#MISSING[@]} )); then
    fail "Missing required tools: ${MISSING[*]}"
fi
ok "Required binaries present (docker, python3, ollama, curl, ss)"

# Python dependencies — auto-install only when core packages are missing,
# unless overridden by --deps / --skip-deps / --deps-only.
CORE_PKGS=(fastapi uvicorn langchain langchain_neo4j neo4j qdrant_client sentence_transformers reportlab dotenv multipart)
case "$DEPS_MODE" in
    skip)
        warn "Skipping dependency check (--skip-deps)" ;;
    force|only)
        install_deps ;;
    auto)
        if py_has "${CORE_PKGS[@]}"; then
            ok "Core Python packages already installed"
        else
            warn "Core Python packages missing — installing (use --skip-deps to bypass)"
            install_deps
        fi ;;
esac

if [[ "$DEPS_MODE" == "only" ]]; then
    ok "Dependencies installed — exiting (--deps-only)"
    exit 0
fi

# .env sanity — services degrade quietly without external API keys.
if [[ -f "$ENV_FILE" ]]; then
    ok ".env present ($ENV_FILE)"
else
    log "External integration settings can be supplied through the environment."
    warn "Create it with ABUSEIPDB_API_KEY, SHUFFLE_API_*, THEHIVE_* to enable them."
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 1 — Docker containers
# ═══════════════════════════════════════════════════════════════════════════════
hdr "PHASE 1 — Docker Infrastructure"

if ! command -v docker &>/dev/null; then
    fail "docker not found in PATH"
fi

# Ensure Docker daemon is running
if ! docker info &>/dev/null; then
    log "Docker daemon not running — starting..."
    systemctl start docker 2>/dev/null || fail "Could not start Docker daemon"
    sleep 3
fi

# Use port reachability as ground truth — avoids conflicts when legacy
# containers (different names, same ports) are already running.
NEO4J_UP=0; QDRANT_UP=0; RABBIT_UP=0
port_open 7687 && NEO4J_UP=1 && ok "Neo4j  :7687  already up"
port_open 6333 && QDRANT_UP=1 && ok "Qdrant :6333  already up"
port_open 5672 && RABBIT_UP=1 && ok "RabbitMQ :5672  already up"

if (( NEO4J_UP && QDRANT_UP && RABBIT_UP )); then
    ok "All infrastructure containers running — skipping docker compose"
else
    log "Starting missing containers via docker compose..."
    # Build a selective service list so we don't try to bind already-open ports
    COMPOSE_SVCS=()
    (( NEO4J_UP  == 0 )) && COMPOSE_SVCS+=(neo4j)
    (( QDRANT_UP == 0 )) && COMPOSE_SVCS+=(qdrant)
    (( RABBIT_UP == 0 )) && COMPOSE_SVCS+=(rabbitmq)
    docker compose -f "$COMPOSE_FILE" up -d "${COMPOSE_SVCS[@]}" \
        > "$LOG_DIR/docker_compose.log" 2>&1 \
        || fail "docker compose failed — see $LOG_DIR/docker_compose.log"
fi

# Wait for infrastructure ports
log "Waiting for infrastructure ports..."
wait_for_port "Neo4j Bolt"       7687 90
wait_for_port "Neo4j HTTP"       7474 30
wait_for_port "Qdrant"           6333 60
wait_for_port "RabbitMQ AMQP"   5672 60
wait_for_port "RabbitMQ Mgmt"  15672 30

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 2 — Ollama + model
# ═══════════════════════════════════════════════════════════════════════════════
hdr "PHASE 2 — Ollama + ${OLLAMA_MODEL}"

if ! command -v ollama &>/dev/null; then
    fail "ollama not found in PATH — install from https://ollama.ai"
fi

if port_open 11434; then
    ok "Ollama already running on :11434"
else
    log "Starting Ollama server..."
    nohup ollama serve > "$LOG_DIR/ollama.log" 2>&1 &
    save_pid "ollama" $!
    wait_for_port "Ollama" 11434 30
fi

# Pull model if not present
if ! ollama list 2>/dev/null | grep -q "^${OLLAMA_MODEL}"; then
    log "Pulling ${OLLAMA_MODEL} (this may take a while on first run)..."
    ollama pull "$OLLAMA_MODEL" 2>&1 | tail -3
    ok "${OLLAMA_MODEL} ready"
else
    ok "${OLLAMA_MODEL} already downloaded"
fi

# GPU warm-up — keeps model hot so first real request is instant
log "Warming ${OLLAMA_MODEL} into GPU (background)..."
curl -sf -X POST "${OLLAMA_URL:-http://localhost:11434}/api/generate" \
    -H "Content-Type: application/json" \
    -d "{\"model\":\"${OLLAMA_MODEL}\",\"prompt\":\"hi\",\"stream\":false,\"keep_alive\":-1,\"options\":{\"num_ctx\":8192}}" \
    > /dev/null 2>&1 &
ok "GPU warm-up dispatched"

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 3 — Python API services
# ═══════════════════════════════════════════════════════════════════════════════
hdr "PHASE 3 — API Services"

# 3a. Atlas AI backend + AI-UI dashboard — single process, single port (5500)
# callbackWrapper.py serves the FastAPI endpoints AND the Ai-UI static dashboard
# from the same port, so there's no separate static file server anymore.
# Loads sentence-transformer model on startup (~5s if cached)
log "Starting Atlas analyst API (loads the embedding model)..."
start_python "atlas_backend" "atlas_backend" 5500 "$BACKEND_DIR" \
    python3 callbackWrapper.py

# 3b. Neo4j Bridge API (port 8000)
if [[ -f "$AI_UI_DIR/bridge-neo4j.py" ]]; then
    log "Starting Neo4j bridge API..."
    start_python "bridge" "bridge_neo4j" 8000 "$AI_UI_DIR" python3 bridge-neo4j.py
else
    warn "Optional Neo4j bridge is unavailable in $AI_UI_DIR."
fi

# 3c. Knowledge Control / Rule Engine UI (port 8001)
log "Starting Knowledge Control UI..."
start_python "kb_control" "kb_control" 8001 "$KB_CONTROL_DIR" \
    python3 atlas_kb.py

# 3d. Reverse-Engineering microservice (port 5055) — static malware analysis
#     Phase 2 uses Ghidra headless for decompilation/syscall/memory analysis.
if [ -x "$GHIDRA_HOME/support/analyzeHeadless" ]; then
    ok "Ghidra found at $GHIDRA_HOME (deep static analysis enabled)"
else
    warn "Ghidra not found at GHIDRA_HOME=$GHIDRA_HOME — deep static analysis (decompile/"
    warn "syscalls/memory map) will be unavailable; triage still works. Set GHIDRA_HOME."
fi
log "Starting Reverse-Engineering service..."
start_python "re_service" "re_service" 5055 "$RE_SERVICE_DIR" \
    python3 re_api.py

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 4 — IntelBroker Graph Pipeline (c1 → c2/c3 → c4/c5 + Suricata)
# ═══════════════════════════════════════════════════════════════════════════════
hdr "PHASE 4 — Graph Pipeline Workers"

# Verify consumers can reach RabbitMQ before spawning
log "Verifying RabbitMQ connectivity..."
for attempt in {1..10}; do
    if curl -sf -u "${RABBITMQ_USER:-guest}:${RABBITMQ_PASSWORD:-guest}" "${RABBITMQ_MANAGEMENT_URL:-http://localhost:15672}/api/overview" \
            > /dev/null 2>&1; then
        ok "RabbitMQ management API reachable"
        break
    fi
    if (( attempt == 10 )); then
        warn "RabbitMQ management API not ready — consumers may retry on connect"
    fi
    sleep 2
done

# Verify consumers can reach Neo4j
log "Verifying Neo4j connectivity..."
for attempt in {1..15}; do
    if curl -sf "${NEO4J_HTTP_URL:-http://localhost:7474}" > /dev/null 2>&1; then
        ok "Neo4j HTTP reachable"
        break
    fi
    if (( attempt == 15 )); then
        warn "Neo4j HTTP not responding — consumers may fail on first write"
    fi
    sleep 3
done

log "Launching pipeline workers from $GRAPH_DIR ..."
start_consumer "c1" "c1-routing_to_update_or_create.py" "c1_router"
start_consumer "c2" "c2-create_new_node.py"              "c2_node_create"
start_consumer "c3" "c3-update_exsiting_node.py"         "c3_node_update"
start_consumer "c4" "c4-snapshot_finerprint.py"          "c4_snapshot"
start_consumer "c5" "c5-save-fingerprint.py"             "c5_fingerprint"

# Suricata consumer (runs from graph dir as a module)
SURICATA_SCRIPT="suricata/consumer.py"
if pgrep -f "python3.*suricata" > /dev/null 2>&1; then
    ok "suricata consumer already running  (skipping)"
else
    (
        cd "$GRAPH_DIR"
        nohup python3 -m suricata.consumer \
            > "$LOG_DIR/suricata_consumer.log" 2>&1 &
        save_pid "suricata_consumer" $!
    )
    ok "Started suricata consumer  (PID $(cat "$PID_DIR/suricata_consumer.pid" 2>/dev/null || echo '?'))"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 5 — Status table
# ═══════════════════════════════════════════════════════════════════════════════
hdr "PHASE 5 — Service Status"
sleep 2  # brief settle time

check_port() {
    local port="$1"
    if port_open "$port"; then
        echo -e "${GREEN}  UP${NC}"
    else
        echo -e "${RED} DOWN${NC}"
    fi
}

echo ""
printf "  ${BOLD}%-28s %-10s %s${NC}\n" "SERVICE" "PORT" "STATUS"
printf "  %s\n" "──────────────────────────────────────────────"

declare -A SERVICES=(
    ["Neo4j Bolt"]="7687"
    ["Neo4j Browser"]="7474"
    ["Qdrant / RAG"]="6333"
    ["RabbitMQ AMQP"]="5672"
    ["RabbitMQ Dashboard"]="15672"
    ["Ollama"]="11434"
    ["Atlas (UI + API)"]="5500"
    ["Neo4j Bridge API"]="8000"
    ["Knowledge Control"]="8001"
    ["RE Service"]="5055"
)

# Print in a fixed order
for svc in "Neo4j Bolt" "Neo4j Browser" "Qdrant / RAG" \
           "RabbitMQ AMQP" "RabbitMQ Dashboard" "Ollama" \
           "Atlas (UI + API)" "Neo4j Bridge API" "Knowledge Control" "RE Service"; do
    port="${SERVICES[$svc]}"
    status=$(check_port "$port")
    printf "  %-28s :%-9s %s\n" "$svc" "$port" "$status"
done

echo ""
echo -e "  ${BOLD}Pipeline workers${NC}"
for w in c1 c2 c3 c4 c5 suricata_consumer; do
    pidfile="$PID_DIR/${w}.pid"
    if [[ -f "$pidfile" ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
        echo -e "  ${GREEN}  UP${NC}  $w  (PID $(cat "$pidfile"))"
    elif pgrep -f "python3.*${w%-*}" > /dev/null 2>&1; then
        echo -e "  ${GREEN}  UP${NC}  $w"
    else
        echo -e "  ${YELLOW}UNKN${NC}  $w  (check $LOG_DIR/)"
    fi
done

echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${GREEN}║        ATLAS SOC PLATFORM IS RUNNING         ║${NC}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${CYAN}Analyst API${NC}       →  http://localhost:5500/docs"
echo -e "  ${CYAN}Knowledge Control${NC}   →  http://localhost:8001"
echo -e "  ${CYAN}Neo4j Browser${NC}       →  http://localhost:7474"
echo -e "  ${CYAN}Qdrant Dashboard${NC}    →  http://localhost:6333/dashboard"
echo -e "  ${CYAN}RabbitMQ Dashboard${NC}  →  http://localhost:15672"
if [[ -f "$AI_UI_DIR/bridge-neo4j.py" ]]; then
    echo -e "  ${CYAN}Neo4j Bridge${NC}        →  http://localhost:8000/docs"
fi
echo ""
echo -e "  ${DIM}Logs  →  $LOG_DIR/${NC}"
echo -e "  ${DIM}PIDs  →  $PID_DIR/${NC}"
echo -e "  ${DIM}Stop  →  bash $SCRIPT_DIR/stop_atlas.sh${NC}"
echo ""
