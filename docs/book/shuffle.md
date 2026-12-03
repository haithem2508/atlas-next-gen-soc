# Shuffle workflow compiler

Atlas can turn a short YAML description into a Shuffle SOAR workflow: nodes, canvas positions, branches, authentication and a webhook trigger.

```mermaid
flowchart LR
  A["model picks blocks"] --> B["build_workflow"]
  C["model writes YAML"] --> V["validate_workflow"] --> D["create_shuffle_workflow"]
  B --> W["WorkflowCompiler"]
  D --> W
  W --> API["Shuffle API"]
```

## The input language

```yaml
name: Demo
trigger: {type: webhook, label: demo}
steps:
  - {id: start, app: Shuffle Tools, action: repeat_back_to_me, params: {call: hi}}
  - if: "$start.score >= 50"
    then: [{id: hot,  app: Shuffle Tools, action: repeat_back_to_me, params: {call: hot}}]
    else: [{id: cold, app: Shuffle Tools, action: repeat_back_to_me, params: {call: cold}}]
  - {id: join, app: Shuffle Tools, action: repeat_back_to_me, params: {call: done}}
```

**Verified** compiler output:

```mermaid
flowchart LR
  T(["webhook"]) --> S["start"]
  S -- "score larger than 50" --> H["hot"]
  S -- "negated" --> C["cold"]
  H --> J["join"]
  C --> J
```

## Recursive layout and branch joining

```python
def _process(
    self,
    steps: list,
    actions: list,
    branches: list,
    col: int,
    row: int,
    prev_ids: list[str],
    entry_conditions: Optional[list[dict]] = None,
) -> tuple[list[str], int, int]:
    """
    Recursively process a list of steps, appending to `actions` and `branches`.

    Args:
        steps:             List of step dicts from the YAML.
        actions:           Accumulator — Shuffle action dicts.
        branches:          Accumulator — Shuffle branch dicts.
        col:               Current column index (maps to canvas x).
        row:               Current row index (maps to canvas y).
        prev_ids:          IDs of nodes that should connect to the next step.
        entry_conditions:  Conditions to apply only on the FIRST outgoing edge
                           (used when entering a then/else branch).

    Returns:
        (last_node_ids, next_col, max_row_used)
    """
    entry_conditions = entry_conditions or []
    max_row = row
    used_entry = False  # Track whether we've consumed the entry_conditions yet

    for step in steps:
        if "if" in step:
            # ── Conditional block ─────────────────────────────────────────
            inner_cond = _parse_condition(step["if"])
            then_steps = step.get("then", [])
            else_steps = step.get("else", [])

            # Combine any inherited entry_conditions with the new condition
            if not used_entry and entry_conditions:
                then_conds = entry_conditions + [inner_cond]
                else_conds = entry_conditions + [_negate(inner_cond)]
            else:
                then_conds = [inner_cond]
                else_conds = [_negate(inner_cond)]

            # Process the "then" branch (same row)
            then_last, then_col, then_max_row = self._process(
                then_steps, actions, branches,
                col=col, row=row,
                prev_ids=prev_ids,
                entry_conditions=then_conds,
            )
            max_row = max(max_row, then_max_row)
            used_entry = True

            if else_steps:
                # Process the "else" branch (pushed down below then's max row)
                else_last, else_col, else_max_row = self._process(
                    else_steps, actions, branches,
                    col=col, row=max_row + 1,
                    prev_ids=prev_ids,
                    entry_conditions=else_conds,
                )
                col = max(then_col, else_col)
                prev_ids = then_last + else_last
                max_row = max(max_row, else_max_row)
            else:
                col = then_col
                prev_ids = then_last

        else:
            # ── Regular action node ───────────────────────────────────────
            x = 200 + col * SPACING_X
            y = 200 + row * SPACING_Y
            action = self._make_action(step, x, y)
            actions.append(action)

            # Inline conditions: on the step override entry_conditions
            inline_raw = step.get("conditions")
            if inline_raw and isinstance(inline_raw, list):
                # Conditions expressed as a list of dicts on the step itself
                inline_conds = _parse_conditions_list(inline_raw)
                conds = inline_conds
            else:
                # Apply entry_conditions only on the first edge(s); subsequent are unconditional
                conds = entry_conditions if not used_entry else []

            for src_id in prev_ids:
                branches.append(self._make_branch(src_id, action["id"], conds or None))

            prev_ids = [action["id"]]
            used_entry = True
            max_row = max(max_row, row)
            col += 1

    return prev_ids, col, max_row
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/shuffle_workflow.py#L485-L580"><code>shuffle_workflow.py</code> · lines 485–580</a></div>

## Layered credential resolution

```python
def _make_action(self, step: dict, x: int, y: int) -> dict:
    """
    Convert a step dict into a Shuffle action (node) dict.

    Authentication is resolved automatically:
    1. If Shuffle has a configured auth for this app → sets authentication_id.
       Use step.get("auth") to name a preferred auth label if multiple exist.
    2. Else if .env has credentials for this app → injects them as parameters.
    3. Explicit YAML params always take precedence over both.
    """
    label = step["id"]
    app_id, app_version, app_name = self._resolve_app(step.get("app", "Shuffle Tools"))
    node_id = str(uuid.uuid4())

    # YAML-specified params (highest priority)
    yaml_params: dict = step.get("params", {})

    # Try Shuffle-managed auth first
    preferred_auth_label: Optional[str] = step.get("auth")
    auth_id = self._resolve_auth(app_name, preferred_label=preferred_auth_label)

    # If no Shuffle auth, inject from .env (only for missing params)
    if not auth_id:
        env_extras = self._env_params_for(app_name, yaml_params)
        merged_params = {**env_extras, **yaml_params}  # YAML wins
    else:
        merged_params = yaml_params

    parameters = [
        {
            "id": str(uuid.uuid4()),
            "name": k,
            "value": str(v),
            "variant": "STATIC_VALUE",
        }
        for k, v in merged_params.items()
    ]

    action: dict = {
        "id": node_id,
        "label": label,
        "name": step["action"],
        "app_name": app_name,
        "app_id": app_id,
        "app_version": app_version,
        "parameters": parameters,
        "position": {"x": float(x), "y": float(y)},
        "is_valid": True,
        "errors": [],
    }
    if auth_id:
        action["authentication_id"] = auth_id
    return action
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/shuffle_workflow.py#L413-L465"><code>shuffle_workflow.py</code> · lines 413–465</a></div>

Shuffle-managed authentication wins; environment variables fill gaps for the few apps that need them; explicit YAML overrides environment values.

## Building blocks

| Block | Does |
| --- | --- |
| `timestamp` | Record event time |
| `ip_enrichment` | AbuseIPDB, VirusTotal, GreyNoise, MISP |
| `hash_enrichment`, `domain_enrichment`, `url_enrichment` | Matching reputation lookups |
| `wazuh_agent` | Agent processes and vulnerabilities |
| `thehive_alert`, `thehive_case` | Create alert, or case with observable and task |
| `cortex_analysis` | Run analyzers |
| `discord_notify` | Notify the channel |
| `misp_event` | Publish threat intelligence |
| `checkpoint_block` | Add a firewall block |

```python
SCENARIO_PRESETS = {
    "ssh_brute_force": {
        "description": "SSH / RDP brute force attack detection and response.",
        "trigger_fields": {
            "src_ip": "attacker IP",
            "dst_hostname": "target hostname",
            "fail_count": "number of failed attempts",
            "alert_id": "source alert reference",
        },
        "blocks": ["timestamp", "ip_enrichment", "thehive_alert", "thehive_case", "discord_notify"],
    },
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/workflow_blocks.py#L315-L325"><code>workflow_blocks.py</code> · lines 315–325</a></div>

Other presets: `malware_detection`, `phishing_email`, `wazuh_critical_alert`, `ip_threat_hunt`.

`WORKFLOW_NODES.md` beside the code documents app actions and parameters, and is what `get_workflow_docs` returns to the model.

## Limits to know

- `>=` compiles to "larger than" and `<=` to "less than", so the boundary value is excluded.
- Validation needs a Shuffle API key; without it, nothing is said about the YAML itself.
- A successful deployment proves a workflow exists, not that it ran.
