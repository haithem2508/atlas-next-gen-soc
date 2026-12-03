import os
import re
import io
import json
import math
import textwrap
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests
from dotenv import dotenv_values
from langchain.tools import tool

# ── Env / auth ────────────────────────────────────────────────────────────────

_env_path = Path(__file__).parent / ".env"
_env = dotenv_values(_env_path) if _env_path.exists() else {}

def _thehive_url() -> str:
    return os.environ.get("THEHIVE_URL", _env.get("THEHIVE_URL") or "https://localhost:5443")

def _thehive_key() -> str:
    return os.environ.get("THEHIVE_API_KEY", _env.get("THEHIVE_API_KEY") or "")

def _hive_headers() -> dict:
    return {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {_thehive_key()}",
    }

# ── Observable type config ────────────────────────────────────────────────────

_TYPE_CFG = {
    "ip":         {"color": "#e74c3c", "label": "IP ADDRESS",  "abbr": "IP",   "emoji": "🌐"},
    "domain":     {"color": "#e67e22", "label": "DOMAIN",      "abbr": "DOM",  "emoji": "🔗"},
    "hash":       {"color": "#f39c12", "label": "FILE HASH",   "abbr": "HASH", "emoji": "#️⃣"},
    "filename":   {"color": "#2ecc71", "label": "FILE PATH",   "abbr": "FILE", "emoji": "📄"},
    "process":    {"color": "#3498db", "label": "PROCESS",     "abbr": "PROC", "emoji": "⚙️"},
    "user-agent": {"color": "#fd79a8", "label": "USER AGENT",  "abbr": "UA",   "emoji": "🌍"},
    "registry":   {"color": "#1abc9c", "label": "REGISTRY",    "abbr": "REG",  "emoji": "📋"},
    "other":      {"color": "#9b59b6", "label": "ENTITY",      "abbr": "ENT",  "emoji": "👤"},
}
_DEFAULT_CFG = {"color": "#95a5a6", "label": "UNKNOWN", "abbr": "???", "emoji": "📌"}

# ── Compact MITRE ATT&CK lookup ───────────────────────────────────────────────

_MITRE = {
    "T1548":     ("Abuse Elevation Control Mechanism",  "Privilege Escalation"),
    "T1548.003": ("Sudo and Sudo Caching",              "Privilege Escalation"),
    "T1548.004": ("Elevated Execution with Prompt",     "Privilege Escalation"),
    "T1098":     ("Account Manipulation",               "Persistence"),
    "T1098.001": ("Additional Credentials",             "Persistence"),
    "T1078":     ("Valid Accounts",                     "Defense Evasion"),
    "T1078.003": ("Local Accounts",                     "Defense Evasion"),
    "T1059":     ("Command & Scripting Interpreter",    "Execution"),
    "T1059.001": ("PowerShell",                         "Execution"),
    "T1059.003": ("Windows Command Shell",              "Execution"),
    "T1059.004": ("Unix Shell",                         "Execution"),
    "T1021":     ("Remote Services",                    "Lateral Movement"),
    "T1021.001": ("Remote Desktop Protocol",            "Lateral Movement"),
    "T1021.002": ("SMB / Windows Admin Shares",         "Lateral Movement"),
    "T1055":     ("Process Injection",                  "Defense Evasion"),
    "T1003":     ("OS Credential Dumping",              "Credential Access"),
    "T1003.001": ("LSASS Memory",                       "Credential Access"),
    "T1190":     ("Exploit Public-Facing Application",  "Initial Access"),
    "T1133":     ("External Remote Services",           "Initial Access"),
    "T1071":     ("Application Layer Protocol",         "Command & Control"),
    "T1071.001": ("Web Protocols",                      "Command & Control"),
    "T1105":     ("Ingress Tool Transfer",              "Command & Control"),
    "T1053":     ("Scheduled Task / Job",               "Persistence"),
    "T1053.005": ("Scheduled Task",                     "Persistence"),
    "T1136":     ("Create Account",                     "Persistence"),
    "T1136.001": ("Local Account",                      "Persistence"),
    "T1027":     ("Obfuscated Files or Information",    "Defense Evasion"),
    "T1140":     ("Deobfuscate / Decode Files",         "Defense Evasion"),
    "T1112":     ("Modify Registry",                    "Defense Evasion"),
    "T1566":     ("Phishing",                           "Initial Access"),
    "T1566.001": ("Spearphishing Attachment",           "Initial Access"),
    "T1486":     ("Data Encrypted for Impact",          "Impact"),
    "T1490":     ("Inhibit System Recovery",            "Impact"),
    "T1041":     ("Exfiltration Over C2 Channel",       "Exfiltration"),
    "T1567":     ("Exfiltration Over Web Service",      "Exfiltration"),
}

_SEV_LABELS = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
_SEV_COLORS = {1: "#2ecc71", 2: "#f39c12", 3: "#e67e22", 4: "#e74c3c"}
_SEV_LABELS_BRACKET = {1: "[ LOW ]", 2: "[ MEDIUM ]", 3: "[ HIGH ]", 4: "[ CRITICAL ]"}
_TLP_LABELS = {0: "WHITE", 1: "GREEN", 2: "AMBER", 3: "RED"}
_PAP_LABELS = {0: "WHITE", 1: "GREEN", 2: "AMBER", 3: "RED"}

# ── Graph image generator (Graphviz / dot) ────────────────────────────────────

# Severity border colors — used only on the incident node border
_SEV_DOT_COLORS = {1: "#27ae60", 2: "#e67e22", 3: "#e74c3c", 4: "#8e44ad"}

# One fill color per observable type — muted palette, readable on white
_TYPE_DOT_COLOR = {
    "ip":         "#d6eaf8",   # light blue
    "domain":     "#fdebd0",   # light orange
    "hash":       "#fef9e7",   # light yellow
    "filename":   "#eafaf1",   # light green
    "process":    "#e8daef",   # light purple
    "user-agent": "#fdf2f8",   # light pink
    "registry":   "#d5f5e3",   # mint
    "other":      "#f2f3f4",   # light grey
}
_TYPE_DOT_BORDER = {
    "ip":         "#2e86c1",
    "domain":     "#ca6f1e",
    "hash":       "#b7950b",
    "filename":   "#1e8449",
    "process":    "#6c3483",
    "user-agent": "#c0392b",
    "registry":   "#1a5276",
    "other":      "#626567",
}


def _generate_graph_image(title: str, observables: list, tags: list, severity: int) -> bytes:
    """
    Render a clean Graphviz dot graph and return the PNG bytes.
    White background, no neon colors, minimal decoration.
    """
    import graphviz

    sev_label  = _SEV_LABELS.get(severity, "UNKNOWN")
    sev_color  = _SEV_DOT_COLORS.get(severity, "#e74c3c")
    short_title = (title[:60] + "...") if len(title) > 60 else title
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    dot = graphviz.Digraph(
        name="ThreatGraph",
        format="png",
        graph_attr={
            "bgcolor":    "white",
            "rankdir":    "LR",          # left-to-right flow
            "splines":    "ortho",
            "nodesep":    "0.6",
            "ranksep":    "1.0",
            "fontname":   "Helvetica",
            "fontsize":   "11",
            "label":      f"{short_title}\\n{sev_label}  |  {ts}",
            "labelloc":   "t",
            "labeljust":  "l",
            "margin":     "0.4",
        },
        node_attr={
            "fontname": "Helvetica",
            "fontsize": "10",
            "style":    "filled",
            "shape":    "box",
        },
        edge_attr={
            "fontname":  "Helvetica",
            "fontsize":  "9",
            "color":     "#aaaaaa",
            "arrowsize": "0.7",
        },
    )

    # Incident node
    dot.node(
        "__INC__",
        label=f"INCIDENT\\n{sev_label}",
        shape="diamond",
        fillcolor=sev_color,
        fontcolor="white",
        color=sev_color,
        fontsize="11",
        fontname="Helvetica-Bold",
        width="1.2",
    )

    # Observable nodes + edges
    for i, obs in enumerate(observables):
        dtype = obs.get("dataType", "other")
        data  = obs.get("data", "")
        msg   = obs.get("message", "")
        cfg   = _TYPE_CFG.get(dtype, _DEFAULT_CFG)

        short_val = (data[:30] + "...") if len(data) > 30 else data
        node_label = f"{cfg['label']}\\n{short_val}"

        fill   = _TYPE_DOT_COLOR.get(dtype, "#f2f3f4")
        border = _TYPE_DOT_BORDER.get(dtype, "#626567")

        nid = f"obs_{i}"
        dot.node(nid, label=node_label, fillcolor=fill, color=border, fontcolor="#1a1a1a")

        edge_label = msg[:22] if msg else dtype
        dot.edge("__INC__", nid, label=edge_label, color=border, fontcolor="#555555")

    # Render to PNG bytes via a temp file
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "graph"
        dot.render(str(out_path), cleanup=True)
        png_path = out_path.with_suffix(".png")
        if not png_path.exists():
            # graphviz appends format extension
            png_path = Path(str(out_path) + ".png")
        return png_path.read_bytes()


# ── ASCII attack-chain diagram ────────────────────────────────────────────────

def _build_ascii_chain(title: str, observables: list) -> str:
    """Generate a professional ASCII attack-chain block. Renders in any Markdown viewer."""

    def _safe(s: str, n: int = 32) -> str:
        s = str(s).replace("\\", "/").replace("\n", " ")
        return (s[:n] + "...") if len(s) > n else s

    TYPE_ICONS = {
        "ip": "🌐", "domain": "🔗", "hash": "🔑", "filename": "📄",
        "process": "⚙️", "user-agent": "🌍", "registry": "📋", "other": "👤",
    }
    TYPE_STYLES = {
        "ip":        "fill:#922b21,stroke:#e74c3c,color:#fff",
        "domain":    "fill:#784212,stroke:#e67e22,color:#fff",
        "hash":      "fill:#7d6608,stroke:#f39c12,color:#fff",
        "filename":  "fill:#1e8449,stroke:#2ecc71,color:#fff",
        "process":   "fill:#1a5276,stroke:#3498db,color:#fff",
        "user-agent":"fill:#6c3483,stroke:#fd79a8,color:#fff",
        "registry":  "fill:#0e6655,stroke:#1abc9c,color:#fff",
        "other":     "fill:#2c2c54,stroke:#9b59b6,color:#fff",
    }

    lines = ["```mermaid", "graph LR"]
    short_title = _safe(title, 40)
    lines.append(f'    INC["🚨 INCIDENT<br/><b>{short_title}</b>"]')
    lines.append("    style INC fill:#922b21,stroke:#e74c3c,color:#ffffff,font-weight:bold")

    node_ids = {}
    ip_ids, proc_ids, user_ids, file_ids = [], [], [], []

    for i, obs in enumerate(observables):
        dtype = obs.get("dataType", "other")
        data  = obs.get("data", "")
        icon  = TYPE_ICONS.get(dtype, "📌")
        nid   = f"N{i}"
        node_ids[i] = nid
        short = _safe(data, 28)

        lines.append(f'    {nid}["{icon} {dtype.upper()}<br/>{short}"]')
        style = TYPE_STYLES.get(dtype, TYPE_STYLES["other"])
        lines.append(f"    style {nid} {style}")

        if dtype == "ip":       ip_ids.append(nid)
        elif dtype == "process": proc_ids.append(nid)
        elif dtype == "other":   user_ids.append(nid)
        elif dtype in ("filename", "hash"): file_ids.append(nid)

    # Incident → all observables
    for i, obs in enumerate(observables):
        rel = (obs.get("message") or obs.get("dataType", "related"))[:20]
        lines.append(f'    INC -->|"{rel}"| {node_ids[i]}')

    # Cross-links: user → process, process → ip, process → file
    for u in user_ids:
        for p in proc_ids:
            lines.append(f"    {u} -->|executed| {p}")
    for p in proc_ids:
        for ip in ip_ids:
            lines.append(f"    {p} -->|connected| {ip}")
        for f in file_ids:
            lines.append(f"    {p} -->|dropped| {f}")

    # Build ASCII chain body
    short_title = _safe(title, 55)
    chain_lines = [f"[INCIDENT]  {short_title}"]
    for i, obs in enumerate(observables):
        dtype  = obs.get("dataType", "other")
        data   = _safe(obs.get("data", ""), 36)
        msg    = _safe(obs.get("message", ""), 38)
        abbr   = _TYPE_CFG.get(dtype, _DEFAULT_CFG)["abbr"]
        prefix = "    +-- " if i < len(observables) - 1 else "    +-- "
        chain_lines.append(f"{prefix}[{abbr:<4}]  {data:<36}  {msg}")
    return "```\n" + "\n".join(chain_lines) + "\n```"


# ── Description builder ───────────────────────────────────────────────────────

def _build_rich_description(
    title: str,
    description: str,
    observables: list,
    tags: list,
    summary: str,
    severity: int,
    tlp: Optional[int],
    pap: Optional[int],
    graph_embed: str = "",
) -> str:
    ts        = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    sev_label = _SEV_LABELS.get(severity, "UNKNOWN")
    sev_brkt  = _SEV_LABELS_BRACKET.get(severity, f"[ SEV {severity} ]")
    tlp_label = _TLP_LABELS.get(tlp, "N/A") if tlp is not None else "N/A"
    pap_label = _PAP_LABELS.get(pap, "N/A") if pap is not None else "N/A"

    # ── ASCII attack chain ────────────────────────────────────────────────────
    ascii_chain = _build_ascii_chain(title, observables) if observables else ""

    # ── IOC table — no emoji, clean type labels ───────────────────────────────
    ioc_rows = ""
    for i, obs in enumerate(observables, 1):
        dtype = obs.get("dataType", "other")
        cfg   = _TYPE_CFG.get(dtype, _DEFAULT_CFG)
        data  = obs.get("data", "")
        msg   = obs.get("message", "N/A")
        ioc   = "Yes" if obs.get("ioc", True) else "No"
        ioc_rows += f"| {i} | {cfg['label']} | `{data}` | {msg} | {ioc} |\n"
    if not ioc_rows:
        ioc_rows = "|  -  |  -  | No observables collected |  -  |  -  |\n"

    # ── MITRE table ───────────────────────────────────────────────────────────
    mitre_pattern = re.compile(r"T\d{4}(?:\.\d{3})?", re.IGNORECASE)
    found_techniques, seen = [], set()
    for tag in (tags or []):
        m = mitre_pattern.match(tag.strip())
        if m:
            tid = m.group().upper()
            if tid not in seen:
                seen.add(tid)
                name, tactic = _MITRE.get(tid, ("See ATT&CK Navigator", " - "))
                found_techniques.append((tid, name, tactic))
    mitre_rows = ""
    for tid, name, tactic in found_techniques:
        url = f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
        mitre_rows += f"| [{tid}]({url}) | {name} | {tactic} |\n"
    if not mitre_rows:
        mitre_rows = "|  -  | No MITRE techniques tagged |  -  |\n"

    # ── Tags — plain text, no backtick pills ─────────────────────────────────
    tag_str = "  |  ".join(tags or []) or "None"

    # ── Response actions derived from observable types ────────────────────────
    dtypes  = {obs.get("dataType") for obs in observables}
    actions = ["- [ ] Verify finding with additional graph queries before escalating"]
    if "ip" in dtypes:
        actions += [
            "- [ ] Block or isolate all identified IP addresses at the perimeter firewall",
            "- [ ] Search for additional connections to these IPs across other endpoints",
        ]
    if "process" in dtypes:
        actions += [
            "- [ ] Collect and preserve full process execution logs including parent chain",
            "- [ ] Submit process hashes to threat intelligence (VirusTotal / MISP)",
        ]
    if "other" in dtypes:
        actions += [
            "- [ ] Audit all activity under the identified user accounts",
            "- [ ] Force password reset and revoke active sessions for flagged accounts",
        ]
    if "filename" in dtypes or "hash" in dtypes:
        actions += [
            "- [ ] Hunt identified files or hashes across the full endpoint fleet",
            "- [ ] Quarantine and submit samples for malware analysis",
        ]
    actions += [
        "- [ ] Preserve disk image and memory dump of affected hosts for forensics",
        "- [ ] Assess lateral movement risk to adjacent systems",
        "- [ ] Update case timeline and close or escalate as appropriate",
    ]
    actions_block = "\n".join(actions)

    # ── Graph section — reference note + ASCII chain ─────────────────────────
    if graph_embed:
        graph_section = f"{graph_embed}\n\n---\n\n## Attack Chain\n\n{ascii_chain}"
    else:
        graph_section = f"## Attack Chain\n\n{ascii_chain}"

    md = f"""# THREAT ANALYSIS  -  {sev_brkt}

**Atlas SOC AI**  |  {ts}  |  Neo4j Graph Investigation

---

## Graph Visualization

{graph_section}

---

## Executive Summary

{summary or description}

---

## Investigation Notes

{description}

---

## Indicators of Compromise

| # | Type | Value | Context | Malicious |
|:--|:-----|:------|:--------|:----------|
{ioc_rows}
---

## MITRE ATT&CK

| Technique | Name | Tactic |
|:----------|:-----|:-------|
{mitre_rows}
---

## Classification

| Field | Value |
|:------|:------|
| Severity | **{sev_label}** |
| TLP | {tlp_label} |
| PAP | {pap_label} |
| Source | Atlas SOC AI  -  Neo4j Threat Graph |
| Generated | {ts} |

---

## Tags

{tag_str}

---

## Response Actions

{actions_block}

---
*Generated by Atlas SOC AI from live Neo4j threat graph data.*
"""
    return md.strip()


# ── File attachment ───────────────────────────────────────────────────────────

def _attach_image(entity_type: str, entity_id: str, image_bytes: bytes, filename: str) -> dict:
    """
    Upload a PNG as a file-type observable on a TheHive case or alert.
    TheHive doesn't expose a separate attachment endpoint  -  files are uploaded
    via the observable endpoint with dataType=file and multipart form data.
    """
    url = f"{_thehive_url()}/api/v1/{entity_type}/{entity_id}/observable"
    headers = {"Authorization": f"Bearer {_thehive_key()}"}
    obs_meta = json.dumps({
        "dataType": "file",
        "message":  "Atlas SOC AI  -  Threat Graph Visualization",
        "ioc":      False,
        "tlp":      2,
        "tags":     ["atlas-graph"],
    })
    try:
        resp = requests.post(
            url,
            files={
                "observable": ("blob", obs_meta, "application/json"),
                "attachment": (filename, io.BytesIO(image_bytes), "image/png"),
            },
            headers=headers,
            verify=False,
            timeout=20,
        )
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        return {"error": str(e)}


# ── Tools ─────────────────────────────────────────────────────────────────────

@tool
def create_thehive_case(
    title: str,
    description: str = "",
    severity: int = 2,
    observables: Optional[list] = None,
    status: str = "New",
    summary: Optional[str] = None,
    tags: Optional[list] = None,
    tlp: Optional[int] = None,
    pap: Optional[int] = None,
    startdate: Optional[str] = None,
    enddate: Optional[str] = None,
    assignee: Optional[str] = None,
    casetemplate: Optional[str] = None,
) -> dict:
    """
    Creates a new security case in TheHive with a rich visual description,
    embedded Mermaid attack-chain diagram, and an attached Neo4j-style threat
    graph image.

    IMPORTANT  -  ALWAYS DO THESE STEPS BEFORE CALLING THIS TOOL:
    1. Query the graph to collect all involved IPs, processes, file hashes,
       users, hosts, and domains.
    2. Build a title that names the specific threat and the affected asset.
       BAD: "Suspicious Activity"
       GOOD: "Mimikatz Credential Dump on DESKTOP-42 by user jsmith"
    3. Pass EVERY collected IOC in `observables`  -  never call with empty
       observables when graph data contains indicators.

    REQUIRED PARAMETERS:
    - title (str): Specific, descriptive incident name.
    - description (str): Full investigation narrative  -  what graph queries
                         revealed, which nodes were suspicious, raw values,
                         affected assets, timeline, MITRE ATT&CK techniques.
    - severity (int): 1=Low, 2=Medium, 3=High, 4=Critical

    CRITICAL PARAMETER:
    - observables (list): IOC dicts from graph investigation. Each entry:
        {"dataType": "ip|domain|hash|filename|process|user-agent|registry|other",
         "data": "<raw value>", "message": "<context>", "ioc": true}

    OPTIONAL PARAMETERS:
    - status (str): "New" | "InProgress" | "Closed". Default: "New"
    - summary (str): One-line executive summary.
    - tags (list): MITRE IDs + threat keywords. E.g. ["T1059.001","lateral-movement"]
    - tlp (int): 0=WHITE, 1=GREEN, 2=AMBER, 3=RED
    - pap (int): 0=WHITE, 1=GREEN, 2=AMBER, 3=RED
    - startdate (str): ISO 8601. E.g. "2026-04-13T12:00:00Z"
    - enddate (str): ISO 8601.
    - assignee (str): Analyst username.
    - casetemplate (str): TheHive case template name.

    SEVERITY GUIDE:
        1 = Low      → Single anomaly, no lateral movement
        2 = Medium   → Multiple related events, unconfirmed
        3 = High     → Confirmed malicious, multiple assets affected
        4 = Critical → Active breach, privilege compromise, exfiltration
    """
    # ── Coerce model outputs that arrive in wrong types ───────────────────────
    if isinstance(observables, str):
        try:    observables = json.loads(observables)
        except: observables = []
    if isinstance(severity, str):
        severity = {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(severity.lower(), 2)
    if not isinstance(severity, int) or severity not in (1, 2, 3, 4):
        severity = 2
    if isinstance(tlp, str):
        tlp = int(tlp) if tlp.isdigit() else None
    if isinstance(pap, str):
        pap = int(pap) if pap.isdigit() else None
    # Strip <parameter ...> fragments that qwen3 occasionally injects
    _param_re = re.compile(r'",?\s*\n?<parameter[^>]*>[^<]*', re.DOTALL)
    description = _param_re.sub("", description or "").rstrip('"\n ,') or title
    if summary:
        summary = _param_re.sub("", summary).rstrip('"\n ,')

    base_url = _thehive_url()
    headers  = _hive_headers()
    obs      = [o for o in (observables or []) if isinstance(o, dict)]

    # Reference note shown in description; hi-res PNG is attached as a file observable below
    graph_embed = "*Threat graph PNG is attached as a file observable — open the **Observables** tab to view and download it.*"

    rich_desc = _build_rich_description(
        title=title, description=description, observables=obs,
        tags=tags or [], summary=summary or "", severity=severity,
        tlp=tlp, pap=pap, graph_embed=graph_embed,
    )

    payload = {
        "title":  title,
        "description": rich_desc,
        "severity": severity,
        "status": status,
    }
    if summary:      payload["summary"]      = summary
    if tags:         payload["tags"]         = tags
    if tlp is not None:  payload["tlp"]      = tlp
    if pap is not None:  payload["pap"]      = pap
    if startdate:    payload["startDate"]    = startdate
    if enddate:      payload["endDate"]      = enddate
    if assignee:     payload["assignee"]     = assignee
    if casetemplate: payload["caseTemplate"] = casetemplate

    resp = requests.post(f"{base_url}/api/v1/case",
        data=json.dumps(payload), headers=headers, verify=False)
    resp.raise_for_status()
    case    = resp.json()
    case_id = case.get("_id") or case.get("id")

    # ── Attach observables ────────────────────────────────────────────────────
    obs_results = []
    if obs and case_id:
        for o in obs:
            obs_payload = {
                "dataType": o.get("dataType", "other"),
                "data":     o.get("data", ""),
                "message":  o.get("message", ""),
                "ioc":      o.get("ioc", True),
                "tlp":      o.get("tlp", tlp if tlp is not None else 2),
                "tags":     o.get("tags", tags or []),
            }
            try:
                r = requests.post(f"{base_url}/api/v1/case/{case_id}/observable",
                    data=json.dumps(obs_payload), headers=headers, verify=False)
                r.raise_for_status()
                obs_results.append(r.json())
            except Exception as e:
                obs_results.append({"error": str(e), "observable": obs_payload})

    # ── Generate and attach threat graph image ────────────────────────────────
    graph_result = {}
    if case_id:
        try:
            img_bytes   = _generate_graph_image(title, obs, tags or [], severity)
            graph_result = _attach_image("case", case_id, img_bytes,
                                         f"threat_graph_{case_id}.png")
        except Exception as e:
            graph_result = {"error": str(e)}

    return {
        "case":              case,
        "observables_added": obs_results,
        "graph_attached":    graph_result,
    }


@tool
def create_thehive_alert(
    title: str,
    description: str = "",
    observables: Optional[list] = None,
    type: str = "neo4j",
    source: str = "Atlas-AI",
    sourceref: Optional[str] = None,
    severity: int = 2,
    status: str = "New",
    summary: Optional[str] = None,
    tags: Optional[list] = None,
    tlp: Optional[int] = None,
    pap: Optional[int] = None,
    date: Optional[int] = None,
    assignee: Optional[str] = None,
    casetemplate: Optional[str] = None,
    externallink: Optional[str] = None,
) -> dict:
    """
    Creates a new security alert in TheHive with a rich visual description,
    embedded Mermaid attack-chain diagram, and an attached threat graph image.

    USE ALERT vs CASE:
    - ALERT: preliminary, single IOC, unconfirmed, needs triage
    - CASE:  confirmed multi-asset incident, needs full IR workflow

    IMPORTANT  -  ALWAYS DO THESE STEPS BEFORE CALLING THIS TOOL:
    1. Query the graph for all involved IPs, processes, users, hashes, files.
    2. Build a specific title naming the observable and the source host.
    3. Pass ALL collected IOCs in `observables`.

    REQUIRED PARAMETERS:
    - title (str): Specific alert name. E.g. "Outbound Beacon to 198.51.100.3:4444 from DESKTOP-07"
    - description (str): What the graph showed  -  raw values, node context, timing.

    CRITICAL PARAMETER:
    - observables (list): IOC dicts from graph queries. Same format as create_thehive_case.

    OPTIONAL PARAMETERS:
    - type (str): Alert type. Default: "neo4j"
    - source (str): Source system. Default: "Atlas-AI"
    - sourceref (str): Unique ref for deduplication. Auto-generated if omitted.
    - severity (int): 1=Low, 2=Medium, 3=High, 4=Critical. Default: 2
    - status (str): "New" | "InProgress" | "Closed". Default: "New"
    - summary (str): One-line summary.
    - tags (list): MITRE IDs + threat keywords.
    - tlp / pap (int): 0–3 scale.
    - date (int): Unix timestamp in ms.
    - assignee (str): Analyst username.
    - casetemplate (str): Template if alert is promoted to a case.
    - externallink (str): External reference URL.
    """
    # ── Coerce model outputs that arrive in wrong types ───────────────────────
    if isinstance(observables, str):
        try:    observables = json.loads(observables)
        except: observables = []
    if isinstance(severity, str):
        severity = {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(severity.lower(), 2)
    if not isinstance(severity, int) or severity not in (1, 2, 3, 4):
        severity = 2
    if isinstance(tlp, str):
        tlp = int(tlp) if tlp.isdigit() else None
    if isinstance(pap, str):
        pap = int(pap) if pap.isdigit() else None
    _param_re = re.compile(r'",?\s*\n?<parameter[^>]*>[^<]*', re.DOTALL)
    description = _param_re.sub("", description or "").rstrip('"\n ,') or title
    if summary:
        summary = _param_re.sub("", summary).rstrip('"\n ,')

    base_url = _thehive_url()
    headers  = _hive_headers()
    obs      = [o for o in (observables or []) if isinstance(o, dict)]

    graph_embed = "*Threat graph PNG is attached as a file observable — open the **Observables** tab to view and download it.*"

    rich_desc = _build_rich_description(
        title=title, description=description, observables=obs,
        tags=tags or [], summary=summary or "", severity=severity,
        tlp=tlp, pap=pap, graph_embed=graph_embed,
    )

    payload = {
        "title":       title,
        "description": rich_desc,
        "type":        type,
        "source":      source,
        "sourceRef":   sourceref or f"ATLAS-{title[:30].replace(' ', '-').upper()}",
        "severity":    severity,
        "status":      status,
    }
    if summary:      payload["summary"]      = summary
    if tags:         payload["tags"]         = tags
    if tlp is not None:  payload["tlp"]      = tlp
    if pap is not None:  payload["pap"]      = pap
    if date is not None: payload["date"]     = date
    if assignee:     payload["assignee"]     = assignee
    if casetemplate: payload["caseTemplate"] = casetemplate
    if externallink: payload["externalLink"] = externallink
    if obs:
        payload["observables"] = [
            {
                "dataType": o.get("dataType", "other"),
                "data":     o.get("data", ""),
                "message":  o.get("message", ""),
                "ioc":      o.get("ioc", True),
                "tlp":      o.get("tlp", tlp if tlp is not None else 2),
                "tags":     o.get("tags", tags or []),
            }
            for o in obs
        ]

    resp = requests.post(f"{base_url}/api/v1/alert",
        data=json.dumps(payload), headers=headers, verify=False)
    resp.raise_for_status()
    alert    = resp.json()
    alert_id = alert.get("_id") or alert.get("id")

    # ── Generate and attach threat graph image ────────────────────────────────
    graph_result = {}
    if alert_id:
        try:
            img_bytes    = _generate_graph_image(title, obs, tags or [], severity)
            graph_result = _attach_image("alert", alert_id, img_bytes,
                                          f"threat_graph_{alert_id}.png")
        except Exception as e:
            graph_result = {"error": str(e)}

    return {"alert": alert, "graph_attached": graph_result}
