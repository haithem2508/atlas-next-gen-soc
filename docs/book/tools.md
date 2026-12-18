# Tool layer

The analyst sees the environment only through LangChain tools. The API registers **48**.

| Family | Count | Defined in |
| --- | ---: | --- |
| Generic graph exploration | 6 | `callbackWrapper.py` |
| Typed graph investigations | 24 | `ReadQueryData.py` → `database_query.py` |
| Knowledge retrieval | 1 | `knowledgeDb.py` → `RAGSearch.py` |
| Reporting | 2 | `templating_engine.py` |
| Shuffle workflows | 4 | `shuffle_tools.py` |
| TheHive | 2 | `SuffleMicroTools.py` |
| Reputation and containment | 2 | `scanIp.py`, `BlockIP.py` |
| Reverse engineering | 7 | `re_tools.py` |

## Anatomy of a typed tool

A schema describes what the model may ask for; a function decides what the database returns.

```python
class GetDeviceFullSnapshotInput(BaseModel):
    device_name: str = Field(description="The device agent_name (e.g. 'G15', 'DESKTOP-XYZ'). Required.")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/ReadQueryData.py#L81-L82"><code>ReadQueryData.py</code> · lines 81–82</a></div>

```python
get_device_full_snapshot_tool = StructuredTool.from_function(
    func=get_device_full_snapshot,
    name="get_device_full_snapshot",
    description=(
        "Complete 360° investigation snapshot of a device in one call. "
        "Returns: ALL users, ALL processes with parent chains, ALL files accessed, "
        "ALL network connections — with automatic suspicious-item flagging (⚠). "
        "This is your primary deep-dive tool for a specific device. "
        "Use this immediately when a device is flagged as suspicious by any other tool. "
        "Always check flagged processes and non-standard port connections in the output."
    ),
    args_schema=GetDeviceFullSnapshotInput,
)
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/ReadQueryData.py#L84-L96"><code>ReadQueryData.py</code> · lines 84–96</a></div>

The description does real work: it tells the model *when* to use the tool and what to do next.

## Prompt-based scoping

```python
_WORKFLOW_TOOLS  = {'get_workflow_docs', 'build_workflow', 'validate_workflow', 'create_shuffle_workflow'}
_REPORT_TOOLS    = {'generate_threat_report', 'create_soc_report'}
_KB_TOOLS        = {'seek_knowledge'}
_HIVE_TOOLS      = {'create_thehive_case', 'create_thehive_alert'}
_RE_TOOLS_SCOPE  = {'re_list_indicators', 're_triage_sample', 're_static_analysis',
                    're_decompile_function', 're_syscall_trace', 're_memory_map',
                    're_capabilities'}

_WORKFLOW_KW = {'workflow','shuffle','automate','automation','soar','create workflow',
                'build workflow','deploy workflow','playbook','response workflow'}
_REPORT_KW   = {'report','pdf','generate report','export report'}
_KB_KW       = {'knowledge','policy','compliance','intel','threat intel','seek'}
_HIVE_KW     = {'case','alert','incident','thehive','hive','escalate','escalation',
                'open case','create case','open alert','create alert','ticket'}
_RE_KW       = {'reverse','reverse engineer','reverse engineering','malware','sample',
                'indicator','indicators','binary','triage','disassemble','decompile',
                'ghidra','detonate','sandbox','unpack','packed','yara','strings',
                'static analysis','dynamic analysis','executable','payload','rootkit',
                'syscall','entropy','ioc extraction'}
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L648-L666"><code>callbackWrapper.py</code> · lines 648–666</a></div>

```python
def _scope_tools(prompt: str) -> list:
    """Return only the tools relevant to this prompt. Prevents small model from drifting."""
    p = prompt.lower()

    wants_workflow = any(kw in p for kw in _WORKFLOW_KW)
    wants_report   = any(kw in p for kw in _REPORT_KW)
    wants_kb       = any(kw in p for kw in _KB_KW)
    wants_hive     = any(kw in p for kw in _HIVE_KW)
    wants_re       = any(kw in p for kw in _RE_KW)

    scoped = []
    for t in TOOLS:
        if t.name in _WORKFLOW_TOOLS and not wants_workflow:
            continue
        if t.name in _REPORT_TOOLS and not wants_report:
            continue
        if t.name in _KB_TOOLS and not wants_kb:
            continue
        if t.name in _HIVE_TOOLS and not wants_hive:
            continue
        if t.name in _RE_TOOLS_SCOPE and not wants_re:
            continue
        scoped.append(t)

    logger.info(f"Tool scope: {len(scoped)}/{len(TOOLS)} tools for prompt: {prompt[:60]}")
    return scoped
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L668-L693"><code>callbackWrapper.py</code> · lines 668–693</a></div>

| Prompt (verified) | Tools offered |
| --- | ---: |
| "Which process connected to 198.51.100.24?" | 32 |
| "What does policy say?" | 33 (adds `seek_knowledge`) |
| "open a case and make a pdf report" | 36 (adds reports and TheHive) |
| "triage the malware sample" | 39 (adds reverse engineering) |

Matching is by substring. Pinning `rag_collections` on a streaming request always makes knowledge retrieval available.

> **Scoping is not access control.** `block_ip` and `check_ip_reputation` are offered on every turn, and the executor deliberately falls back to the full registry if the model names an unscoped tool. See [limitations](limitations.md) before connecting real response systems.

## Generic exploration tools

```python
@tool("search_graph_entities")
def search_graph_entities(query: str, limit: int = 20) -> str:
    """Search Neo4j threat graph for entities by name or label.
    Returns matching nodes: users, processes, files, IPs, hosts, etc."""
    try:
        cypher = """
        MATCH (n) 
        WHERE n.name CONTAINS $query OR n.label CONTAINS $query OR n.ip CONTAINS $query
        RETURN n.name, n.label, n.severity, n.ip, labels(n) as node_type
        LIMIT $limit
        """
        results = query_neo4j(cypher, {"query": query, "limit": limit})
        return json.dumps(results, indent=2)
    except Exception as e:
        return f"Graph search error: {str(e)}"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L146-L160"><code>callbackWrapper.py</code> · lines 146–160</a></div>

These six tools predate the current graph schema; several filter on properties or labels the workers do not write. The [roadmap](limitations.md) lists the differences.

## Protocol: LangChain tools, not MCP

Tools are plain LangChain `StructuredTool` objects registered in-process and called by the agent loop. The repository contains no Model Context Protocol server, client or transport, so these 48 tools are not reachable from other MCP clients. The schemas above (a Pydantic input model plus a description) are the natural starting point for an MCP server, but none is implemented. See [limitations](limitations.md).
