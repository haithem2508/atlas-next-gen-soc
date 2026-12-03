# Local setup

Use Linux with Python, Docker Compose, Ollama, curl, and iproute2. Create and activate a virtual environment, copy the example environment file, and set a Neo4j password. Use the existing password if you reuse a database volume.

```bash
cp .env.example .env
# Edit .env and set NEO4J_PASSWORD.
set -a
source ./.env
set +a
python -m pip install -r requirements.txt
bash scripts/start_atlas.sh
```

| Service | Local endpoint |
| --- | --- |
| Analyst API and OpenAPI | http://localhost:5500/docs |
| Knowledge Control | http://localhost:8001 |
| Neo4j Browser | http://localhost:7474 |
| Qdrant | http://localhost:6333 |
| RabbitMQ management | http://localhost:15672 |
| Static-analysis service | http://localhost:5055 |

Run the CLI with `python services/analyst/modelCallBack.py`, or stop the stack with `bash scripts/stop_atlas.sh`. The root Compose file manages Neo4j, Qdrant, and RabbitMQ. The startup script also launches the Python services and workers, checks Ollama, and uses `qwen3:8b`. The dependency manifest reflects the development environment and includes CUDA packages. CPU-only installation remains unverified.
