# Local setup

## Requirements

Linux, Python 3.10 or later, Docker with Compose, [Ollama](https://ollama.ai), `curl` and `ss`. Optional: Ghidra and a Java 21 JDK for deep analysis; `graphviz` for TheHive graph images.

## Steps

```bash
git clone https://github.com/haithem2508/atlas-next-gen-soc.git
cd atlas-next-gen-soc
python3 -m venv .venv && source .venv/bin/activate
cp .env.example .env          # then set NEO4J_PASSWORD
set -a; source ./.env; set +a
python -m pip install -r requirements.txt -r services/static-analysis/requirements.txt
bash scripts/start_atlas.sh
```

Both requirements files resolve together on Python 3.12. In a clean environment, installing everything except the Torch, CUDA and Transformers packages let the analyst API import, start and connect to Neo4j (the embedding model was stubbed). The pinned manifest includes GPU packages from the development environment; a full install and CPU-only operation are unverified. TheHive graph images also need the system `graphviz` binary.

## What the launcher does

| Phase | Action |
| --- | --- |
| 0 | Check binaries and core Python packages; install if missing |
| 1 | Start Neo4j, Qdrant and RabbitMQ unless their ports are already open |
| 2 | Start Ollama, pull `qwen3:8b`, warm it |
| 3 | Start analyst API, Knowledge Control, static-analysis service |
| 4 | Start c1–c5 and the Suricata consumer |
| 5 | Print a status table |

Flags: `--deps`, `--skip-deps`, `--deps-only`, `--help`. Logs go to `/tmp/atlas_logs/`, process IDs to `/tmp/atlas_pids/`.

```bash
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/scripts/start_atlas.sh#L77-L88"><code>start_atlas.sh</code> · lines 77–88</a></div>

## Endpoints

| Service | Address |
| --- | --- |
| Analyst API docs | <http://localhost:5500/docs> |
| Knowledge Control | <http://localhost:8001> |
| Static analysis docs | <http://localhost:5055/docs> |
| Neo4j Browser | <http://localhost:7474> |
| Qdrant dashboard | <http://localhost:6333/dashboard> |
| RabbitMQ management | <http://localhost:15672> |

## Verify in dependency order

```bash
docker compose ps
curl -sS http://localhost:5500/health
curl -sS http://localhost:5500/kb/collections
curl -sS http://localhost:5055/health
```

## Stop

```bash
bash scripts/stop_atlas.sh         # Python services and workers
bash scripts/stop_atlas.sh --all   # also Ollama and containers
```

The dashboard front end and the standalone Neo4j bridge are optional and not included; the launcher skips the bridge when absent.

## Infrastructure definition

```yaml
neo4j:
  image: neo4j:latest
  container_name: atlas-neo4j
  environment:
    - NEO4J_AUTH=${NEO4J_USER:-neo4j}/${NEO4J_PASSWORD:?Set NEO4J_PASSWORD}
    - NEO4J_PLUGINS=["apoc"]
    - NEO4J_dbms_security_procedures_unrestricted=apoc.*
    - NEO4J_dbms_memory_heap_initial__size=512m
    - NEO4J_dbms_memory_heap_max__size=2G
  ports:
    - "7474:7474"
    - "7687:7687"
  volumes:
    - neo4j_data:/data
    - neo4j_logs:/logs
    - neo4j_plugins:/plugins
  restart: unless-stopped
  healthcheck:
    test: ["CMD", "wget", "-qO-", "http://localhost:7474"]
    interval: 10s
    timeout: 5s
    retries: 10
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/docker-compose.yml#L3-L24"><code>docker-compose.yml</code> · lines 3–24</a></div>
