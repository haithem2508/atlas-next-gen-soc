"""
shuffle_workflow.py — Create Shuffle SOAR workflows from YAML specs.

YAML FORMAT
-----------

name: My Workflow
description: Optional description

steps:
  # Regular action node
  - id: node_label          # Becomes the label and is used in $references
    app: HTTP               # App display name — UUID looked up automatically
    action: get_requests    # Action/method name on the app
    params:
      url: "https://example.com"
      method: GET

  # Conditional block (if / then / else)
  - if: "$node_label.field == value"
    then:
      - id: success_node
        app: Tools
        action: repeat_back_to_me
        params:
          call: "$node_label.body"
    else:                   # Optional
      - id: failure_node
        app: Tools
        action: repeat_back_to_me
        params:
          call: "Request failed"

  # Steps after an if block connect from ALL branch endings (join)
  - id: notify
    app: Slack
    action: send_message
    params:
      message: "Done"

SUPPORTED CONDITION OPERATORS
------------------------------
  $node.field == value
  $node.field != value
  $node.field >  value
  $node.field <  value
  $node.field >= value
  $node.field <= value
  $node.field contains   value
  $node.field startswith value
  $node.field endswith   value
  $node.field matches    regex

USAGE
-----
  from shuffle_workflow import create_workflow

  # From a YAML file
  result = create_workflow("block_ip.yaml", api_key="...", base_url="http://localhost:5001")
  print("Created:", result.get("id"))

  # From a dict
  spec = {"name": "Test", "steps": [...]}
  result = create_workflow(spec, api_key="...")
"""

import os
import re
import uuid
import yaml
import requests
from pathlib import Path
from typing import Optional
from urllib3.exceptions import InsecureRequestWarning

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent / ".env", override=False)
except ImportError:
    pass  # python-dotenv optional

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)


# ── Constants ─────────────────────────────────────────────────────────────────

# Canvas spacing between nodes (Shuffle canvas units)
SPACING_X = 300
SPACING_Y = 240

# Built-in apps that don't need an API lookup (name.lower() → (app_id, version))
BUILTIN_APPS: dict[str, tuple[str, str]] = {
    "tools":         ("47cc5167-f494-483f-9ca2-a283f46484e5", "1.4.0"),
    "shuffle tools": ("47cc5167-f494-483f-9ca2-a283f46484e5", "1.4.0"),
}

# Apps NOT covered by Shuffle's auth system → inject credentials from .env.
# Map: app_name.lower() → list of (param_name, env_var_name_or_literal)
# If env_var_name starts with a letter and is ALL_CAPS → read from env; otherwise use as literal.
_APP_ENV_CREDENTIALS: dict[str, list[tuple[str, str]]] = {
    "abuseipdb_v2": [
        ("apikey", "ABUSEIPDB_API_KEY"),
        ("url",    "ABUSEIPDB_URL"),          # default: https://api.abuseipdb.com
    ],
    "http": [
        # HTTP has no global credentials — each step sets its own headers/auth.
    ],
}

# Condition operator strings → Shuffle UI operator names.
# Ordered longest-first so multi-char operators match before their prefixes (>= before >).
_OPERATORS: list[tuple[str, str]] = [
    (">=",         "larger than"),   # Shuffle has no gte — use "larger than" with negation for lte
    ("<=",         "less than"),     # same workaround
    ("!=",         "does not equal"),
    ("==",         "equals"),
    (">",          "larger than"),
    ("<",          "less than"),
    ("contains",   "contains"),
    ("startswith", "startswith"),
    ("endswith",   "endswith"),
    ("matches",    "matches regex"),
]


# ── Condition parsing ─────────────────────────────────────────────────────────

def _parse_condition(expr: str, negate: bool = False) -> dict:
    """
    Parse a natural condition string into Shuffle's branch condition format.

    Shuffle stores each branch condition as:
      {
        "condition":   {"name": "condition", "value": "equals", "id": "uuid", "configuration": false},
        "source":      {"name": "source",      "value": "$node.field", "variant": "STATIC_VALUE", "action_field": "", "id": "uuid"},
        "destination": {"name": "destination", "value": "expected",    "variant": "STATIC_VALUE", "action_field": "", "id": "uuid"}
      }

    `configuration: true` means "use the opposite / negate" — used for else branches.

    Examples:
        "$http.status == 200"          →  condition=equals, src=$http.status, dst=200
        "$rep.positives > 5"           →  condition=larger than, src=$rep.positives, dst=5
        "$node.body contains malware"  →  condition=contains, src=$node.body, dst=malware
    """
    expr = expr.strip()
    cond_id = str(uuid.uuid4())

    for op_str, shuffle_op in _OPERATORS:
        if op_str.isalpha():
            pattern = rf"^(.*?)\s+{op_str}\s+(.+)$"
        else:
            pattern = rf"^(.*?)\s*{re.escape(op_str)}\s*(.+)$"

        m = re.match(pattern, expr, re.IGNORECASE)
        if m:
            lhs = m.group(1).strip()
            rhs = m.group(2).strip().strip("\"'")
            return {
                "condition": {
                    "name": "condition",
                    "value": shuffle_op,
                    "id": cond_id,
                    "configuration": negate,
                },
                "source": {
                    "name": "source",
                    "value": lhs,
                    "variant": "STATIC_VALUE",
                    "action_field": "",
                    "id": cond_id,
                },
                "destination": {
                    "name": "destination",
                    "value": rhs,
                    "variant": "STATIC_VALUE",
                    "action_field": "",
                    "id": cond_id,
                },
            }

    raise ValueError(
        f"Cannot parse condition: {expr!r}\n"
        f"Supported operators: ==  !=  >  <  >=  <=  contains  startswith  endswith  matches"
    )


def _parse_condition_dict(d: dict, negate: bool = False) -> dict:
    """
    Parse a condition expressed as a dict (inline YAML format) into Shuffle's branch format.

    Accepted dict format:
        {"condition": ">=", "source": "$node.#field", "value": "50"}
        {"condition": "==", "source": "$node.#field", "value": "malicious"}
        {"condition": "is set",     "source": "$node.#field", "value": ""}
        {"condition": "is not set", "source": "$node.#field", "value": ""}

    This format is used when conditions are specified inline on a step:
        conditions:
          - condition: ">="
            source: "$check_abuseipdb.#data.abuseConfidenceScore"
            value: "50"
    """
    op_str = str(d.get("condition", "==")).strip()
    source  = str(d.get("source", "")).strip()
    value   = str(d.get("value", "")).strip().strip("\"'")
    cond_id = str(uuid.uuid4())

    # Map operator string to Shuffle's internal operator name
    _op_map = {
        ">=":         "larger than",
        "<=":         "less than",
        "!=":         "does not equal",
        "==":         "equals",
        ">":          "larger than",
        "<":          "less than",
        "contains":   "contains",
        "startswith": "startswith",
        "endswith":   "endswith",
        "matches":    "matches regex",
        "is set":     "is set",
        "is not set": "is not set",
    }

    shuffle_op = _op_map.get(op_str)
    if shuffle_op is None:
        # Try case-insensitive partial match
        op_lower = op_str.lower()
        for k, v in _op_map.items():
            if k.lower() == op_lower:
                shuffle_op = v
                break
    if shuffle_op is None:
        shuffle_op = "equals"  # safe fallback

    return {
        "condition": {
            "name": "condition",
            "value": shuffle_op,
            "id": cond_id,
            "configuration": negate,
        },
        "source": {
            "name": "source",
            "value": source,
            "variant": "STATIC_VALUE",
            "action_field": "",
            "id": cond_id,
        },
        "destination": {
            "name": "destination",
            "value": value,
            "variant": "STATIC_VALUE",
            "action_field": "",
            "id": cond_id,
        },
    }


def _parse_conditions_list(raw: list, negate: bool = False) -> list[dict]:
    """
    Convert a list of condition dicts (from inline YAML `conditions:` key) into
    a list of Shuffle branch condition dicts.
    """
    result = []
    for item in raw:
        if isinstance(item, dict):
            result.append(_parse_condition_dict(item, negate=negate))
        elif isinstance(item, str):
            result.append(_parse_condition(item, negate=negate))
    return result


def _negate(cond: dict) -> dict:
    """Return a copy of a condition dict with configuration (negate flag) flipped."""
    import copy
    c = copy.deepcopy(cond)
    c["condition"]["configuration"] = not c["condition"].get("configuration", False)
    return c


# ── Core compiler ─────────────────────────────────────────────────────────────

class WorkflowCompiler:
    """
    Compiles a workflow spec (dict) into a Shuffle API payload and can deploy it.

    The compiler:
    - Resolves app names to UUIDs via the Shuffle API (with caching)
    - Generates UUIDs for all nodes and branches
    - Auto-layouts nodes on the canvas (x/y) from graph topology
    - Flattens nested if/then/else into Shuffle's flat graph + branch conditions
    """

    def __init__(self, api_key: str, base_url: str = "http://localhost:5001"):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        # name.lower() → (app_id, version, canonical_display_name)
        self._app_cache: dict[str, tuple[str, str, str]] = {}
        # name.lower() → list of auth dicts from Shuffle; None = not loaded yet
        self._auth_cache: Optional[dict[str, list[dict]]] = None

    # ── App resolution ────────────────────────────────────────────────────────

    def _resolve_app(self, app_name: str) -> tuple[str, str, str]:
        """Return (app_id, app_version, canonical_name) for the given display name."""
        key = app_name.lower()

        if key in self._app_cache:
            return self._app_cache[key]

        if key in BUILTIN_APPS:
            app_id, version = BUILTIN_APPS[key]
            entry = (app_id, version, "Shuffle Tools")
            self._app_cache[key] = entry
            return entry

        # Fetch all apps from Shuffle and populate cache
        resp = requests.get(
            f"{self.base_url}/api/v1/apps",
            headers=self._headers,
            verify=False,
            timeout=10,
        )
        resp.raise_for_status()
        raw = resp.json()
        apps: list[dict] = raw if isinstance(raw, list) else raw.get("list", raw.get("apps", []))

        for app in apps:
            canonical = app.get("name", "")
            if canonical:
                entry = (
                    app["id"],
                    app.get("app_version", app.get("version", "1.0.0")),
                    canonical,
                )
                self._app_cache[canonical.lower()] = entry

        if key not in self._app_cache:
            available = sorted({a.get("name") for a in apps if a.get("name")})
            raise ValueError(
                f"App '{app_name}' not found in Shuffle.\n"
                f"Available apps (first 20): {available[:20]}"
            )

        return self._app_cache[key]

    # ── Auth resolution ───────────────────────────────────────────────────────

    def _load_auths(self) -> None:
        """Fetch all configured app authentications from Shuffle (once)."""
        if self._auth_cache is not None:
            return
        resp = requests.get(
            f"{self.base_url}/api/v1/apps/authentication",
            headers=self._headers,
            verify=False,
            timeout=10,
        )
        resp.raise_for_status()
        items = resp.json().get("data", [])
        cache: dict[str, list[dict]] = {}
        for item in items:
            if not item.get("active", True):
                continue
            name = item.get("app", {}).get("name", "").lower()
            if name:
                cache.setdefault(name, []).append(item)
        self._auth_cache = cache

    def _resolve_auth(self, app_name: str, preferred_label: Optional[str] = None) -> Optional[str]:
        """
        Return the Shuffle authentication_id for an app, or None if not configured.

        If preferred_label is given, pick the auth whose label contains that string
        (case-insensitive). Otherwise return the first active auth found.
        """
        self._load_auths()
        assert self._auth_cache is not None
        entries = self._auth_cache.get(app_name.lower(), [])
        if not entries:
            return None
        if preferred_label:
            pl = preferred_label.lower()
            for e in entries:
                if pl in e.get("label", "").lower():
                    return e["id"]
        return entries[0]["id"]

    def _env_params_for(self, app_name: str, existing_params: dict) -> dict:
        """
        Return extra params from .env for apps not covered by Shuffle auth.
        Only injects params that are NOT already specified in the YAML.
        """
        key = app_name.lower()
        if key not in _APP_ENV_CREDENTIALS:
            return {}
        extras: dict[str, str] = {}
        for param_name, env_var in _APP_ENV_CREDENTIALS[key]:
            if param_name in existing_params:
                continue  # YAML wins
            val = os.environ.get(env_var, "")
            if val:
                extras[param_name] = val
        return extras

    # ── Node / branch factories ───────────────────────────────────────────────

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

    def _make_branch(
        self,
        src_id: str,
        dst_id: str,
        conditions: Optional[list[dict]] = None,
    ) -> dict:
        """Create a branch (edge) dict, optionally with conditions."""
        branch: dict = {
            "id": str(uuid.uuid4()),
            "source_id": src_id,
            "destination_id": dst_id,
        }
        if conditions:
            branch["conditions"] = conditions
        return branch

    # ── Recursive step processor ──────────────────────────────────────────────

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

    # ── Webhook trigger factory ───────────────────────────────────────────────

    def _make_webhook_trigger(self, label: str) -> dict:
        """Build a Shuffle webhook trigger dict."""
        trigger_id = str(uuid.uuid4())
        return {
            "app_name": "Webhook",
            "app_version": "1.0.0",
            "description": "Custom HTTP input trigger",
            "long_description": "Execute a workflow with an unauthicated POST request",
            "status": "running",
            "errors": [],
            "id": trigger_id,
            "is_valid": True,
            "isStartNode": True,
            "label": label,
            "environment": "onprem",
            "trigger_type": "WEBHOOK",
            "name": "Webhook",
            "tags": None,
            "parameters": [
                {"name": "url",                 "value": "", "multiline": False},
                {"name": "tmp",                 "value": "", "multiline": False},
                {"name": "auth_headers",        "value": "", "multiline": False},
                {"name": "custom_response_body","value": "", "multiline": False},
                {"name": "await_response",      "value": "v1", "multiline": False},
            ],
            "position": {"x": -360.0, "y": 200.0},
            "priority": 0,
        }

    # ── Public interface ──────────────────────────────────────────────────────

    def compile(self, spec: dict) -> dict:
        """
        Convert a workflow spec dict into a Shuffle API payload.

        Does not make any API calls (except app resolution).
        Useful for previewing or testing the compiled output before deploying.

        Optional top-level YAML key:
            trigger:
              type: webhook
              label: my-webhook-label   # label shown in Shuffle UI
        """
        if not isinstance(spec, dict):
            raise ValueError(
                f"Workflow spec must be a YAML mapping (dict), got {type(spec).__name__}. "
                "Make sure your YAML starts with 'name:' and 'steps:' keys at the top level."
            )
        if "name" not in spec:
            raise ValueError("Workflow spec is missing required key: 'name'")
        if "steps" not in spec:
            raise ValueError("Workflow spec is missing required key: 'steps'")
        if not isinstance(spec["steps"], list):
            raise ValueError(
                f"'steps' must be a YAML list, got {type(spec['steps']).__name__}. "
                "Each step should start with '- id: ...'"
            )

        actions: list = []
        branches: list = []
        triggers: list = []

        self._process(
            spec["steps"], actions, branches,
            col=0, row=0,
            prev_ids=[],
            entry_conditions=None,
        )

        if not actions:
            raise ValueError("Workflow spec has no action steps.")

        trigger_spec = spec.get("trigger", {})
        if trigger_spec.get("type", "").lower() == "webhook":
            label = trigger_spec.get("label", "webhook")
            trigger = self._make_webhook_trigger(label)
            triggers.append(trigger)
            # Wire trigger → first action
            branches.insert(0, self._make_branch(trigger["id"], actions[0]["id"]))

        return {
            "name": spec["name"],
            "description": spec.get("description", ""),
            "actions": actions,
            "branches": branches,
            "triggers": triggers,
            "start": actions[0]["id"],
            "is_valid": True,
        }

    def deploy(self, spec: dict) -> dict:
        """Compile a spec dict and POST it to Shuffle. Returns the API response."""
        payload = self.compile(spec)
        resp = requests.post(
            f"{self.base_url}/api/v1/workflows",
            headers=self._headers,
            json=payload,
            verify=False,
            timeout=15,
        )
        resp.raise_for_status()
        return resp.json()

    def deploy_from_yaml(self, path: str) -> dict:
        """Load a YAML file and deploy it as a Shuffle workflow."""
        with open(path) as f:
            spec = yaml.safe_load(f)
        return self.deploy(spec)

    def list_apps(self) -> list[str]:
        """Return sorted list of available app names in this Shuffle instance."""
        resp = requests.get(
            f"{self.base_url}/api/v1/apps",
            headers=self._headers,
            verify=False,
            timeout=10,
        )
        resp.raise_for_status()
        raw = resp.json()
        apps = raw if isinstance(raw, list) else raw.get("list", raw.get("apps", []))
        return sorted({a.get("name") for a in apps if a.get("name")})


# ── Top-level convenience function ────────────────────────────────────────────

def create_workflow(
    source,
    api_key: str,
    base_url: str = "http://localhost:5001",
) -> dict:
    """
    Create a Shuffle workflow from a YAML file path or a spec dict.

    Args:
        source:    Path to a .yaml file  OR  a dict spec.
        api_key:   Shuffle API key.
        base_url:  Shuffle backend URL (default: http://localhost:5001).

    Returns:
        Shuffle API response dict. On success, contains the workflow id.

    Raises:
        ValueError:          If spec is invalid or an app name cannot be resolved.
        requests.HTTPError:  If the Shuffle API returns a non-2xx response.

    Examples:
        # From file
        result = create_workflow("workflows/block_ip.yaml", api_key="abc123")
        print("Workflow ID:", result.get("id"))

        # From dict
        spec = {
            "name": "Quick Test",
            "steps": [
                {"id": "hello", "app": "Tools", "action": "repeat_back_to_me",
                 "params": {"call": "Hello from Python!"}},
            ]
        }
        result = create_workflow(spec, api_key="abc123")
    """
    compiler = WorkflowCompiler(api_key=api_key, base_url=base_url)
    if isinstance(source, str):
        return compiler.deploy_from_yaml(source)
    return compiler.deploy(source)
