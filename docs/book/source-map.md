# Source map

Every maintained file, with the chapter that explains it.

## Graph ingestion: `services/graph-ingestion/`

| File | Role | Chapter |
| --- | --- | --- |
| `c1-routing_to_update_or_create.py` | Router | [Routing](ingestion-models.md) |
| `c2-create_new_node.py` | Node creation | [Node workers](node-workers.md) |
| `c3-update_exsiting_node.py` | Lifecycle | [Node workers](node-workers.md) |
| `c4-snapshot_finerprint.py` | Relationships | [Relationships](relationships.md) |
| `c5-save-fingerprint.py` | Snapshots | [Snapshots](snapshots.md) |
| `neo4j_utils/neo4j_search.py` | Graph operations | [Node workers](node-workers.md) |
| `neo4j_utils/constructors/sysmon_parser.py` | Windows parser | [Routing](ingestion-models.md) |
| `neo4j_utils/constructors/linux_parser.py` | Linux parser | [Linux](linux-parser.md) |
| `neo4j_utils/constructors/raw_log.py` | Entity classes | [Pipeline](pipeline.md) |
| `neo4j_utils/constructors/network_connection.py`, `global-settings.py` | Unused scaffolding | |
| `suricata/{consumer,parser,models,neo4j_ops}.py` | Alert pipeline | [Suricata](graph-evidence.md) |

## Analyst: `services/analyst/`

| File | Role | Chapter |
| --- | --- | --- |
| `callbackWrapper.py` | API and agent loop | [Analyst](analyst.md) |
| `modelCallBack.py` | CLI | [CLI](cli.md) |
| `AtlasTooling/ReadQueryData.py` | Tool schemas | [Tools](tools-and-mcp.md) |
| `AtlasTooling/llm_tools/database_query.py` | Cypher | [Reference](query-reference.md) |
| `AtlasTooling/llm_tools/proprteies/*.py` | Connection settings | [Configuration](configuration.md) |
| `AtlasTooling/model_registry.py`, `cost_guard.py` | Models and budget | [Routing](model-routing.md) |
| `AtlasTooling/knowledgeDb.py`, `llm_tools/RAGSearch.py` | Retrieval | [Knowledge](knowledge.md) |
| `AtlasTooling/templating_engine.py` | PDF reports | [Reports](reports.md) |
| `AtlasTooling/SuffleMicroTools.py` | TheHive | [Integrations](integration-handoffs.md) |
| `AtlasTooling/scanIp.py`, `BlockIP.py` | Reputation, blocking | [Integrations](integration-handoffs.md) |
| `AtlasTooling/shuffle_tools.py`, `shuffle_workflow.py`, `workflow_blocks.py`, `WORKFLOW_NODES.md` | SOAR | [Shuffle](shuffle.md) |
| `AtlasTooling/re_tools.py` | Analysis adapters | [Static analysis](analysis.md) |
| `AtlasTooling/audit_tools.py`, `llm_tools/scanning_tools.py` | Scanner client (identical copies) | [CLI](cli.md) |
| `AtlasTooling/llm_tools/ShuffleMicroTools.py` | Empty placeholder | |
| `indicators/README.md` | Sample drop folder rules | [Static analysis](analysis.md) |

## Other

| Path | Role | Chapter |
| --- | --- | --- |
| `services/static-analysis/{re_api.py,syscall_tables.py,ghidra_scripts/}` | Binary analysis | [Static analysis](analysis.md) |
| `services/knowledge-ingestion/` | PDF pipeline | [Knowledge](knowledge.md) |
| `interfaces/knowledge-control/atlas_kb.py` | Knowledge UI | [Knowledge](knowledge.md) |
| `scripts/`, `docker-compose.yml`, `.env.example` | Deployment | [Setup](setup.md) |
| `examples/` | Synthetic fixture | [Lab 1](investigation.md) |
| `.github/workflows/pages.yml`, `book.toml`, `docs/` | This book | [Operations](operations.md) |
