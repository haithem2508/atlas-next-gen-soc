# Engineering tour

Eight pieces of the codebase that show how Atlas works and the judgement behind it. Each links to a full chapter.

## 1. Routing telemetry by intent

Sysmon event IDs fall into three behaviours: create something, change or remove something, or only relate two existing things. The router encodes that as sets, so each downstream worker has a single job.

```python
# Route to node_create queue
CREATE_IDS    = {"1","3","6","7","11","12","15","17","19","20","21","22"}

# Route to node_lifecycle queue (c3 will distinguish update vs delete)
UPDATE_IDS    = {"2","4","13","25"}
TERMINATE_IDS = {"5","14","23"}
LIFECYCLE_IDS = UPDATE_IDS | TERMINATE_IDS

# Route directly to link_queue — these events only create edges, no new nodes
EDGE_ONLY_IDS = {"8","10","18"}

# All known Sysmon IDs
SYSMON_IDS = CREATE_IDS | LIFECYCLE_IDS | EDGE_ONLY_IDS
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/sysmon_parser.py#L23-L35"><code>sysmon_parser.py</code> · lines 23–35</a></div>

**Shows:** event-driven decomposition, separation of concerns. → [Event routing and parsing](ingestion-models.md)

## 2. Idempotent graph writes

Queues redeliver. Every entity is therefore written with `MERGE` on a chosen identity, so replaying a message updates a node and does not duplicate it.

```python
def merge_node(obj, label: str, merge_keys: list) -> str:
    """
    MERGE a Neo4j node — create if not exists, update in place if found.
    merge_keys: attributes used to identify the node uniquely (must not be None).
    All other non-None attributes are written via SET n += props.
    Returns element ID on success, None on failure.
    """
    properties = vars(obj)

    merge_props = {k: properties[k] for k in merge_keys
                   if k in properties and properties[k] is not None}

    if len(merge_props) < len(merge_keys):
        print(f"⚠️  merge_node: one or more merge keys are None for {label} — skipping")
        return None

    # All non-None properties (including merge keys) for the SET clause
    set_props = {k: v for k, v in properties.items() if v is not None}

    merge_pattern = ", ".join(f"{k}: ${k}" for k in merge_props)
    query = (
        f"MERGE (n:{label} {{{merge_pattern}}}) "
        f"ON CREATE SET n += $set_props, n.created_at = datetime() "
        f"ON MATCH SET n += $set_props "
        f"RETURN elementId(n)"
    )

    params = {**merge_props, "set_props": set_props}

    with get_driver() as driver:
        try:
            result = driver.execute_query(query, **params)
            if result.records:
                return result.records[0][0]
        except Exception as e:
            print(f"❌ Failed to merge {label} node: {e}")
            return None
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/neo4j_search.py#L322-L358"><code>neo4j_search.py</code> · lines 322–358</a></div>

**Shows:** idempotency under at-least-once delivery. → [Node workers](node-workers.md)

## 3. Identity that survives PID reuse

```python
def _merge_process(evt, node_ids):
    p = evt["process"]
    if not p or not p.process_name:
        return
    d = evt["device"]
    p.agent_id = d.agent_id if d else None  # needed for DEVICE-[SPAWNS]->PROCESS
    # Prefer GUID as sole merge key (unique per OS instance);
    # fall back to agent_id+name+pid so same process on different devices stays separate
    if p.process_guid:
        merge_keys = ["process_guid"]
    else:
        merge_keys = ["agent_id", "process_name", "process_pid"]
    nid = merge_node(p, "PROCESS", merge_keys)
    if nid:
        node_ids["process_id"] = nid
        print(f"   ✅ PROCESS: {nid}")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c2-create_new_node.py#L93-L108"><code>c2-create_new_node.py</code> · lines 93–108</a></div>

A Sysmon GUID is preferred. Without one, the key includes the device, so identical process names on two hosts remain two processes.

**Shows:** data modelling for noisy real-world input.

## 4. Recovering what a Linux user actually ran

auditd reports `python3` as the executable. The investigator cares about the script. The parser rebuilds `argv`, recognises interpreters and resolves the script against the working directory.

```python
def _resolve_executed_file(log: dict) -> str | None:
    """
    Determine the absolute path of the file that was actually executed.

      • interpreter run  (python3 poc.py)  → the *script*, made absolute via cwd
                                              → /home/analyst/examples/poc.py
      • direct binary    (/usr/bin/reset)  → the binary on disk (PATH item 0)
    """
    exe   = _get(log, "data.audit.exe")                                  # /usr/bin/python3
    cwd   = _get(log, "data.audit.cwd")                                  # /home/analyst/examples
    path0 = _get(log, "data.audit.file.name", "data.audit.file.path")   # PATH item 0
    argv  = _execve_argv(log)                                            # ["python3","poc.py"]

    base = (exe or path0 or (argv[0] if argv else "")).split("/")[-1].lower()
    is_interp = base in _INTERPRETERS or base.rstrip("0123456789.") in _INTERPRETERS

    if is_interp and len(argv) > 1:
        # first non-flag argv element after the interpreter is the script
        for arg in argv[1:]:
            if arg.startswith("-"):
                continue
            script = arg
            if not script.startswith("/") and cwd:           # relative → resolve via cwd
                script = f"{cwd.rstrip('/')}/{script}"
            return script

    # direct binary execution (or interpreter with no script arg, e.g. `python -c`)
    return path0 or exe or None
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/linux_parser.py#L272-L299"><code>linux_parser.py</code> · lines 272–299</a></div>

**Shows:** domain knowledge of Linux auditing. *Verified:* `python3 poc.py` run from `/home/analyst/examples` resolves to `/home/analyst/examples/poc.py`. → [Linux parsing](linux-parser.md)

## 5. Keeping a small model focused

48 tools are too many to offer a local 8B model on every turn. Specialist families appear only when the prompt calls for them.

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

**Shows:** practical context engineering. *Verified:* a plain connection question is offered 32 of the 48 tools; a malware triage request is offered 39. → [Tool layer](tools-and-mcp.md)

## 6. A flat context window across many tool rounds

```python
def _compact_history_tool_msgs(history: list, keep_from_idx: int, keep_chars: int = 600) -> None:
    """
    Shrink ToolMessage content for every round BEFORE keep_from_idx.
    The model has already processed those results; compacting them now
    frees context for subsequent rounds without losing any information
    the model hasn't used yet. Tool-call IDs are preserved so the
    conversation structure stays valid.
    """
    for i in range(keep_from_idx):
        msg = history[i]
        if isinstance(msg, ToolMessage) and len(msg.content) > keep_chars:
            history[i] = ToolMessage(
                content=msg.content[:keep_chars] + "\n[...compacted]",
                tool_call_id=msg.tool_call_id,
            )
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L820-L834"><code>callbackWrapper.py</code> · lines 820–834</a></div>

Results the model has already read are shrunk, while tool-call IDs stay intact so the message history remains valid for the provider.

**Shows:** LLM cost and context management. → [The agent loop](agent-loop.md)

## 7. A spending circuit breaker

Cloud models cost money, and agent loops can run away. A persisted ledger enforces a soft cap, a hard cap, a kill switch and a spike detector.

```python
def _evaluate_guards(data: dict) -> None:
    """Threshold checks — called with _lock held, immediately after persisting."""
    if data["disabled"]:
        return

    total = data["total_cost_usd"]
    spike = sum(c for _, c in data["recent_calls"])

    if spike >= SPIKE_USD:
        _trip(data, f"spend spike: ${spike:.2f} within {SPIKE_WINDOW_SEC}s (limit ${SPIKE_USD:.2f})")
    elif total >= BUDGET_CAP_USD * NUKE_RATIO:
        _trip(data, f"total spend ${total:.2f} reached nuke threshold "
                    f"({NUKE_RATIO:.0%} of ${BUDGET_CAP_USD:.0f} cap)")
    elif total >= BUDGET_CAP_USD * HARD_CAP_RATIO:
        logger.error(f"💸 Bedrock HARD CAP reached: ${total:.2f} / ${BUDGET_CAP_USD:.0f} "
                     f"— falling back to local models only")
    elif total >= BUDGET_CAP_USD * SOFT_CAP_RATIO:
        logger.warning(f"💸 Bedrock soft cap reached: ${total:.2f} / ${BUDGET_CAP_USD:.0f}")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/cost_guard.py#L119-L136"><code>cost_guard.py</code> · lines 119–136</a></div>

**Shows:** operating AI systems responsibly. → [Model routing and cost guard](model-routing.md)

## 8. Handling hostile input

The static-analysis service accepts suspicious files. It never runs them, and every filename is confined to one directory.

```python
def _safe_sample_path(filename: str) -> Path:
    """
    Resolve a user-supplied filename strictly within INDICATORS_DIR.
    Rejects path traversal, absolute paths, and symlinks escaping the folder.
    """
    if not filename or filename in (".", ".."):
        raise HTTPException(status_code=400, detail="Invalid filename")
    # Disallow any directory separators — samples live flat in the folder
    if "/" in filename or "\\" in filename or os.path.isabs(filename):
        raise HTTPException(status_code=400, detail="Filename must not contain a path")
    candidate = (INDICATORS_DIR / filename).resolve()
    # Confinement check (covers symlink escape after resolve())
    if INDICATORS_DIR not in candidate.parents and candidate != INDICATORS_DIR:
        raise HTTPException(status_code=400, detail="Path escapes indicators directory")
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail=f"No such sample: {filename}")
    return candidate
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/re_api.py#L78-L94"><code>re_api.py</code> · lines 78–94</a></div>

**Shows:** defensive programming at a trust boundary. → [Static binary analysis](analysis.md)

## Where the sharp edges are

Documenting the code surfaced real defects. Some are fixed, such as graph queries that expected relationship types the ingestion workers never wrote. The open ones are listed, with their effect and a proposed fix, in [Known limitations and roadmap](limitations.md).
