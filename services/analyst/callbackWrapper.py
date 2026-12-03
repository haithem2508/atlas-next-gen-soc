"""
Atlas SOC Analyst API — FastAPI endpoint on port 5500
Serves the static dashboard when its assets are available.
Supports streaming via SSE and standard JSON responses.
Fully integrated with Neo4j threat graph database.
"""

import os
import json
import re
import logging
from datetime import datetime
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from pathlib import Path

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/")
RABBITMQ_MANAGEMENT_URL = os.getenv(
    "RABBITMQ_MANAGEMENT_URL", "http://localhost:15672"
).rstrip("/")
NEO4J_HTTP_URL = os.getenv("NEO4J_HTTP_URL", "http://localhost:7474").rstrip("/")

# ── AWS Bedrock bearer-token loader ───────────────────────────────────────────
# Bedrock API keys (ABSK... bearer tokens) are picked up by botocore via the
# AWS_BEARER_TOKEN_BEDROCK env var. We load it from a chmod-600 file in the
# user's home dir (NOT the project tree) so the secret never lands in a
# world-readable or backed-up project path. setdefault() so a real shell-level
# export always wins. Silently no-ops if the file doesn't exist — Bedrock
# entries simply won't pass _bedrock_creds_present() and Atlas stays on local.
def _load_bedrock_token():
    import os
    token_file = Path.home() / ".aws" / "bedrock_token.env"
    if not token_file.exists():
        return
    try:
        from dotenv import dotenv_values
        for k, v in dotenv_values(token_file).items():
            if v:
                os.environ.setdefault(k, v)
    except Exception:
        pass

_load_bedrock_token()

from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from AtlasTooling.BlockIP import block_ip
# ── Neo4j imports ─────────────────────────────────────────────────────────────
from neo4j import GraphDatabase
from neo4j.exceptions import ServiceUnavailable, AuthError

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.DEBUG,
    format='[%(asctime)s] %(name)s - %(levelname)s - %(message)s',
    handlers=[logging.FileHandler('/tmp/atlas.log')],
)
logger = logging.getLogger('Atlas')

# ── Neo4j Connection Setup ────────────────────────────────────────────────────
NEO4J_URI = os.getenv("NEO4J_URI", 'bolt://localhost:7687')
NEO4J_USER = os.getenv("NEO4J_USER", 'neo4j')
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", '')

neo4j_driver = None

def init_neo4j():
    """Initialize Neo4j driver on startup."""
    global neo4j_driver
    try:
        neo4j_driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
        neo4j_driver.verify_connectivity()
        logger.info("✅ Neo4j connected successfully")
        return True
    except (ServiceUnavailable, AuthError) as e:
        logger.error(f"❌ Neo4j connection failed: {e}")
        neo4j_driver = None
        return False

def query_neo4j(cypher: str, params: dict = None) -> list | dict:
    """Execute a Cypher query and return results."""
    if not neo4j_driver:
        raise Exception("Neo4j driver not initialized")
    
    try:
        with neo4j_driver.session() as session:
            result = session.run(cypher, params or {})
            records = [dict(record) for record in result]
            return records if records else {"message": "No results found"}
    except Exception as e:
        logger.error(f"❌ Neo4j query failed: {e}")
        raise Exception(f"Neo4j query error: {str(e)}")

def close_neo4j():
    """Close Neo4j driver on shutdown."""
    global neo4j_driver
    if neo4j_driver:
        neo4j_driver.close()
        logger.info("Neo4j connection closed")

# ── LangChain / Tools ─────────────────────────────────────────────────────────
from langchain_ollama import ChatOllama
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool

# Replace the import section (around line 70-80):

from langchain_ollama import ChatOllama
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from AtlasTooling.SuffleMicroTools import create_thehive_case, create_thehive_alert
from AtlasTooling.scanIp import check_ip_reputation

# ✅ Remove this line:
# from langchain.tools import format_tool_to_openai_function

from AtlasTooling.templating_engine import (
    generate_threat_report as generate_report_tool,
    create_soc_report,
)
from AtlasTooling.shuffle_tools import (
    create_shuffle_workflow,
    deploy_yaml_to_shuffle,
    get_shuffle_tools,
)
# ...rest of imports...
from AtlasTooling.ReadQueryData import (
    get_users_on_device_tool, get_active_devices_tool, get_device_details_tool,
    get_device_full_snapshot_tool, get_user_devices_tool, get_user_activity_tool,
    get_privileged_users_tool, get_user_risk_profile_tool, get_suspicious_processes_tool,
    get_process_chain_tool, get_powershell_activity_tool, get_process_anomalies_tool,
    search_command_patterns_tool, get_network_connections_tool, get_connections_to_ip_tool,
    get_suspicious_ports_tool, get_network_threat_map_tool, get_files_by_user_tool,
    get_suspicious_files_tool, get_user_process_file_chain_tool, detect_lateral_movement_tool,
    get_threat_indicators_tool, search_ioc_in_graph_tool, get_high_risk_correlations_tool,
)
from AtlasTooling.knowledgeDb import knowledge_seeker
from AtlasTooling.re_tools import RE_TOOLS

# ── Neo4j-backed tools ────────────────────────────────────────────────────────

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

@tool("find_graph_relationships")
def find_graph_relationships(entity_name: str, relationship_type: str = None, depth: int = 2) -> str:
    """Find all relationships connecting to an entity in the threat graph.
    Can filter by relationship type (EXECUTED, ACCESSED, CONNECTED_TO, etc.).
    Returns the attack chain/threat connections."""
    try:
        if relationship_type:
            cypher = f"""
            MATCH (start)-[r:{relationship_type}*1..{depth}]-(end)
            WHERE start.name = $entity OR start.ip = $entity
            RETURN start.name, TYPE(r), end.name, end.ip, r.timestamp
            LIMIT 50
            """
        else:
            cypher = f"""
            MATCH (start)-[r*1..{depth}]-(end)
            WHERE start.name = $entity OR start.ip = $entity
            RETURN start.name, TYPE(r), end.name, end.ip, r.timestamp
            LIMIT 50
            """
        results = query_neo4j(cypher, {"entity": entity_name, "depth": depth})
        return json.dumps(results, indent=2)
    except Exception as e:
        return f"Relationship lookup error: {str(e)}"

@tool("detect_graph_anomalies")
def detect_graph_anomalies(threshold: str = "HIGH") -> str:
    """Query Neo4j for anomalous patterns: unusual process chains, rare file access,
    suspicious network connections, privilege escalation attempts."""
    try:
        cypher = """
        MATCH (p:Process)-[e:EXECUTED_BY]->(u:User)
        WHERE p.anomaly_score > 0.7 OR p.severity IN ['CRITICAL', 'HIGH']
        RETURN p.name, u.name, p.command_line, p.severity, p.anomaly_score
        LIMIT 20
        """
        results = query_neo4j(cypher)
        return json.dumps(results, indent=2)
    except Exception as e:
        return f"Anomaly detection error: {str(e)}"

@tool("get_threat_path")
def get_threat_path(source: str, target: str) -> str:
    """Find the shortest attack path between two entities in the threat graph.
    Useful for understanding how an attacker moved from point A to point B."""
    try:
        cypher = """
        MATCH path = shortestPath((start)-[*]-(end))
        WHERE (start.name = $source OR start.ip = $source) AND (end.name = $target OR end.ip = $target)
        RETURN [node IN nodes(path) | node.name] as path, LENGTH(path) as hops
        LIMIT 5
        """
        results = query_neo4j(cypher, {"source": source, "target": target})
        return json.dumps(results, indent=2)
    except Exception as e:
        return f"Threat path error: {str(e)}"

@tool("export_subgraph")
def export_subgraph(entity_name: str, output_format: str = "json") -> str:
    """Export a subgraph centered on an entity for visualization or reporting.
    Formats: json, csv, cypher."""
    try:
        cypher = """
        MATCH (center)-[r*0..3]-(connected)
        WHERE center.name = $entity OR center.ip = $entity
        RETURN {
            center: center,
            connections: collect({
                target: connected.name,
                relationship: TYPE(r),
                properties: properties(r)
            })
        } as subgraph
        """
        results = query_neo4j(cypher, {"entity": entity_name})
        
        if output_format == "csv":
            return json.dumps({"note": "CSV export", "data": results})
        elif output_format == "cypher":
            return f"// Cypher query for {entity_name}:\n{cypher}"
        else:
            return json.dumps(results, indent=2)
    except Exception as e:
        return f"Subgraph export error: {str(e)}"

@tool("correlate_graph_indicators")
def correlate_graph_indicators(ioc1: str, ioc2: str) -> str:
    """Find common connections between two IOCs in the threat graph.
    Helps identify if they're part of the same attack campaign."""
    try:
        cypher = """
        MATCH (ioc1)-[r1*1..2]-(common)-[r2*1..2]-(ioc2)
        WHERE (ioc1.name = $ioc1 OR ioc1.ip = $ioc1) AND (ioc2.name = $ioc2 OR ioc2.ip = $ioc2)
        RETURN common.name, common.label, COUNT(*) as connection_count
        ORDER BY connection_count DESC
        LIMIT 10
        """
        results = query_neo4j(cypher, {"ioc1": ioc1, "ioc2": ioc2})
        return json.dumps(results, indent=2)
    except Exception as e:
        return f"Correlation error: {str(e)}"

# ── Add Neo4j tools to TOOLS list ─────────────────────────────────────────────
TOOLS = [
    # Graph/Neo4j tools
    search_graph_entities,
    find_graph_relationships,
    detect_graph_anomalies,
    get_threat_path,
    export_subgraph,
    correlate_graph_indicators,
    
    # Existing data query tools
    get_users_on_device_tool, get_active_devices_tool, get_device_details_tool,
    get_device_full_snapshot_tool, get_user_devices_tool, get_user_activity_tool,
    get_privileged_users_tool, get_user_risk_profile_tool, get_suspicious_processes_tool,
    get_process_chain_tool, get_powershell_activity_tool, get_process_anomalies_tool,
    search_command_patterns_tool, get_network_connections_tool, get_connections_to_ip_tool,
    get_suspicious_ports_tool, get_network_threat_map_tool, get_files_by_user_tool,
    get_suspicious_files_tool, get_user_process_file_chain_tool, detect_lateral_movement_tool,
    get_threat_indicators_tool, search_ioc_in_graph_tool, get_high_risk_correlations_tool,
    knowledge_seeker, create_soc_report, generate_report_tool,
    *get_shuffle_tools(),create_thehive_case,create_thehive_alert,block_ip,check_ip_reputation,

    # Reverse-engineering / malware analysis tools
    *RE_TOOLS,
]

TOOLS_MAP = {tool.name: tool for tool in TOOLS}

# ── System prompt ─────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """\
You are Atlas, a SOC analyst AI. You have tools to query a Neo4j security graph \
(devices, users, processes, network connections, files) and a threat-intel/policy \
knowledge base. Investigate by calling tools, then answer from what they return.

Ground every claim in tool output — never state a conclusion the data doesn't \
support. An IP being external, a process being unfamiliar, or a port being \
non-standard is not by itself evidence of malice; only call something suspicious \
or malicious when the graph or knowledge base actually shows indicators for it. \
If the data is thin or ambiguous, say so plainly instead of filling the gap with \
a guess.

Choose whichever tools actually answer the question — call only what you need to \
ground the answer, not every related tool. Reach for correlation/chain tools \
(process↔device↔user↔file/network) when the question is about relationships, not \
just isolated facts.

Specific behaviors:
- Active investigation scope: when a message starts with an "[ACTIVE INVESTIGATION \
SCOPE — ...]" block, the analyst has filtered their graph view to a specific subset \
of devices/OS/users. Pass that scope's devices/os into get_threat_indicators, \
get_suspicious_processes, get_network_threat_map, detect_lateral_movement, and \
get_privileged_users (each accepts optional devices/os arguments) so your sweep \
matches what the analyst is actually looking at — never report on devices or users \
outside the stated scope unless they explicitly ask you to broaden it.
- Reports/PDFs: call create_soc_report directly with the title — it queries the \
live graph itself, so do not gather data for it first. When an active investigation \
scope is set, also pass its devices/os into create_soc_report so the PDF reflects \
exactly what the analyst is looking at, not the whole graph.
- Workflows/automation/playbooks: only call get_workflow_docs/build_workflow when \
the user explicitly asks to create or automate one.
- TheHive cases and alerts: before calling create_thehive_case or create_thehive_alert, \
you MUST first query the graph to collect all relevant IOCs. Always include a specific \
title naming the threat and the affected host/user. Always populate the observables list \
with every IP address, process command line, file path, file hash, username, and domain \
that your graph queries returned — never create a case or alert with empty observables \
when the investigation data contains indicators. Set TLP=2 (AMBER) and severity based \
on what the graph actually shows. Use create_thehive_alert for unconfirmed/single-IOC \
findings; use create_thehive_case for confirmed multi-asset incidents.
- Never output YAML, Python, JSON, or code blocks, and never describe how to call \
a tool — call it directly through the tool-calling mechanism.
- Write in a professional, plain-text style. Do NOT use emojis, emoticons, or \
decorative symbols anywhere in your responses — use words and standard punctuation only.
"""
# ── Helpers ───────────────────────────────────────────────────────────────────

def _strip_think(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

# Emoji / pictographic ranges — stripped from model output for a professional,
# text-only response style. Deliberately excludes arrows (→ ←) and box-drawing/
# geometric bullets (● ▪) which are legitimate typography, not emojis.
_EMOJI_RE = re.compile(
    "[\U0001F300-\U0001FAFF"   # emoji, pictographs, symbols & supplemental
    "\U00002600-\U000026FF"    # miscellaneous symbols (⚠ ☠ ☢ ✈ ☑)
    "\U00002700-\U000027BF"    # dingbats (✅ ✔ ✂ ➡ ✨ ✱)
    "\U00002300-\U000023FF"    # technical / clocks (⏰ ⏳ ⌛ ⎙)
    "\U00002B00-\U00002BFF"    # misc symbols & arrows (⭐ ⬇ ⬆ ⬛)
    "\U0001F000-\U0001F0FF"    # mahjong / dominoes / cards
    "\U0001F1E6-\U0001F1FF"    # regional indicators (flags)
    "\U0000FE00-\U0000FE0F"    # variation selectors (emoji-style modifier)
    "\U0000200D"               # zero-width joiner (compound emoji)
    "]+",
    flags=re.UNICODE,
)

def _strip_emojis(text: str) -> str:
    """Remove emojis/pictographs and tidy the whitespace they leave behind."""
    if not text:
        return text
    cleaned = _EMOJI_RE.sub("", text)
    # collapse spaces left where an emoji used to be, but preserve newlines
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r" +\n", "\n", cleaned)
    cleaned = re.sub(r"\n +", "\n", cleaned)
    return cleaned.strip()

def _extract_workflow_yaml(text: str) -> str | None:
    for pat in [r"```ya?ml\s*\n(.*?)```", r"```\s*\n(name:.*?)```"]:
        for m in re.findall(pat, text, re.DOTALL | re.IGNORECASE):
            if "steps:" in m and "name:" in m:
                return m.strip()
    return None

def _sse(event: str, data: dict) -> str:
    """Format a Server-Sent Event frame."""
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


def _format_graph_scope(scope) -> str | None:
    """Render the analyst's current filtered-graph view as a compact context
    block. Sent on EVERY turn (not stored once) so the agent always knows what
    subset of the environment is actually on screen — and can pass that same
    device/OS scope into scoped-capable tools instead of sweeping everything."""
    if scope is None or not scope.node_count:
        return None
    bits = [f"{scope.node_count} nodes / {scope.edge_count} edges visible"]
    if scope.os:
        bits.append(f"OS in view: {', '.join(scope.os)}")
    if scope.devices:
        bits.append(f"devices in view: {', '.join(scope.devices)}")
    if scope.users:
        bits.append(f"users in view: {', '.join(scope.users)}")
    return (
        "[ACTIVE INVESTIGATION SCOPE — the analyst has filtered the graph view "
        "to this subset; ground your answer in it and confine any scoped tool "
        "calls (device/OS parameters) to exactly these devices/OS — do not "
        "report on devices or users outside this scope unless explicitly asked "
        f"to broaden the view]\n{'; '.join(bits)}"
    )

# ── Session store — in-memory + disk persistence ──────────────────────────────
import time as _time

SESSION_DIR = Path(__file__).parent / "atlas_sessions"
SESSION_DIR.mkdir(exist_ok=True)

sessions: dict[str, list] = {}


def _session_path(session_id: str) -> Path:
    safe = "".join(c for c in session_id if c.isalnum() or c in "_-")
    return SESSION_DIR / f"{safe}.json"


def _save_session(session_id: str, history: list) -> None:
    from langchain_core.messages import message_to_dict
    data = {
        "session_id": session_id,
        "updated": _time.time(),
        "messages": [],
    }
    for m in history:
        try:
            data["messages"].append(message_to_dict(m))
        except Exception:
            pass
    p = _session_path(session_id)
    tmp = p.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(data))
        tmp.replace(p)
    except Exception as e:
        logger.warning(f"Could not save session {session_id}: {e}")


def _load_session(session_id: str) -> list | None:
    from langchain_core.messages import messages_from_dict
    p = _session_path(session_id)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text())
        msgs = messages_from_dict(data.get("messages", []))
        # Always keep SystemMessage as first entry
        if not msgs or not hasattr(msgs[0], 'content') or msgs[0].type != "system":
            msgs = [SystemMessage(content=SYSTEM_PROMPT)] + [m for m in msgs if m.type != "system"]
        return msgs
    except Exception as e:
        logger.warning(f"Could not load session {session_id}: {e}")
        return None


def _display_path(session_id: str) -> Path:
    safe = "".join(c for c in session_id if c.isalnum() or c in "_-")
    return SESSION_DIR / f"{safe}.display.json"


def _save_display(session_id: str, messages: list, updated: float | None = None) -> None:
    """Persist frontend display messages (role/text pairs) sent from the browser."""
    p = _display_path(session_id)
    data = {
        "session_id": session_id,
        "updated": updated or _time.time(),
        "messages": messages,
    }
    tmp = p.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False))
        tmp.replace(p)
    except Exception as e:
        logger.warning(f"Could not save display for {session_id}: {e}")


def _session_display_messages(session_id: str) -> list[dict]:
    """Return human/AI text pairs for a session.
    Prefers the .display.json pushed from the frontend (complete history);
    falls back to parsing the LangChain session file."""
    dp = _display_path(session_id)
    if dp.exists():
        try:
            data = json.loads(dp.read_text())
            msgs = data.get("messages", [])
            if msgs:
                return msgs
        except Exception:
            pass

    # Fallback: parse the LangChain session file
    p = _session_path(session_id)
    if not p.exists():
        return []
    try:
        raw_msgs = json.loads(p.read_text()).get("messages", [])
        display = []
        for m in raw_msgs:
            mtype = m.get("type", "")
            if mtype == "human":
                content = m.get("data", {}).get("content", "")
                if isinstance(content, str):
                    content = re.sub(r"^/no_think\s*", "", content).strip()
                    content = re.sub(r"^\[ACTIVE INVESTIGATION SCOPE[^\]]*\].*?\n\n", "", content, flags=re.DOTALL).strip()
                    if content:
                        display.append({"role": "user", "text": content})
            elif mtype == "ai":
                content = m.get("data", {}).get("content", "")
                if isinstance(content, str):
                    content = _strip_think(content).strip()
                    if content:
                        display.append({"role": "ai", "text": content})
        return display
    except Exception:
        return []


def _list_all_sessions() -> list[dict]:
    """All persisted sessions sorted newest-first, with display preview.
    Combines .json (LangChain) and .display.json (frontend push) files."""
    seen: set[str] = set()
    entries: list[tuple[float, dict]] = []

    for p in SESSION_DIR.glob("*.json"):
        if p.name.endswith(".display.json") or p.name.endswith(".tmp"):
            continue
        try:
            meta = json.loads(p.read_text())
            sid = meta.get("session_id", p.stem)
            seen.add(sid)
            updated = meta.get("updated", p.stat().st_mtime)
            # Use display file for preview if available
            dp = _display_path(sid)
            preview = ""
            if dp.exists():
                try:
                    dmeta = json.loads(dp.read_text())
                    first = next((m for m in dmeta.get("messages", []) if m.get("role") == "user"), None)
                    if first:
                        preview = first.get("text", "")[:80]
                    updated = max(updated, dmeta.get("updated", 0))
                except Exception:
                    pass
            if not preview:
                msgs = meta.get("messages", [])
                first_human = next(
                    (m.get("data", {}).get("content", "") for m in msgs if m.get("type") == "human"), ""
                )
                if isinstance(first_human, str):
                    first_human = re.sub(r"^/no_think\s*", "", first_human).strip()
                    first_human = re.sub(r"^\[ACTIVE INVESTIGATION SCOPE[^\]]*\].*?\n\n", "", first_human, flags=re.DOTALL).strip()
                    preview = first_human[:80]
            entries.append((updated, {"id": sid, "updated": updated, "preview": preview}))
        except Exception:
            pass

    # Also include display-only sessions (no LangChain file yet)
    for dp in SESSION_DIR.glob("*.display.json"):
        try:
            dmeta = json.loads(dp.read_text())
            sid = dmeta.get("session_id", dp.stem.replace(".display", ""))
            if sid in seen:
                continue
            updated = dmeta.get("updated", dp.stat().st_mtime)
            first = next((m for m in dmeta.get("messages", []) if m.get("role") == "user"), None)
            preview = first.get("text", "")[:80] if first else ""
            entries.append((updated, {"id": sid, "updated": updated, "preview": preview}))
        except Exception:
            pass

    entries.sort(key=lambda x: -x[0])
    return [e for _, e in entries]


def get_or_create_session(session_id: str) -> list:
    if session_id not in sessions:
        loaded = _load_session(session_id)
        sessions[session_id] = loaded if loaded else [SystemMessage(content=SYSTEM_PROMPT)]
    return sessions[session_id]

# ── FastAPI app ───────────────────────────────────────────────────────────────

async def _warmup_model():
    """Pre-load model into GPU so first real request is fast."""
    import httpx
    try:
        async with httpx.AsyncClient(timeout=60) as client:
            await client.post(
                f"{OLLAMA_URL}/api/generate",
                json={"model": "qwen3:8b", "prompt": "hi", "stream": False,
                      "keep_alive": -1, "options": {"num_ctx": 8192}},
            )
        logger.info("✅ Model pre-warmed in GPU")
    except Exception as e:
        logger.warning(f"Model warm-up failed (non-fatal): {e}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("🚀 Atlas API + UI starting on port 5500")
    init_neo4j()
    await _warmup_model()
    yield
    logger.info("🛑 Atlas API shutting down")
    close_neo4j()

app = FastAPI(title="Atlas SOC Analyst API", version="3.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Request / Response models ─────────────────────────────────────────────────

class GraphScope(BaseModel):
    """Structured snapshot of what's actually visible on the analyst's
    filtered Neo4j graph view — sent on every chat turn so the agent stays
    grounded in the real scope (not a stale one-shot blob) and can confine
    its tool calls to it instead of sweeping the whole environment."""
    node_count: int = 0
    edge_count: int = 0
    devices: list[str] = []
    users: list[str] = []
    os: list[str] = []
    type_counts: dict[str, int] = {}


class PromptRequest(BaseModel):
    prompt: str
    session_id: str = "default"
    stream: bool = True
    rag_collections: list[str] | None = None   # None = agent picks from all; list = restrict to these
    graph_scope: GraphScope | None = None       # the analyst's current filtered graph view, if any

class ResetRequest(BaseModel):
    session_id: str = "default"

class Neo4jQueryRequest(BaseModel):
    query: str
    params: dict = {}

# ── Tool scoping — only expose tools relevant to the request ─────────────────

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


# ── Agent loop ────────────────────────────────────────────────────────────────

import asyncio as _asyncio

from langchain.chat_models import init_chat_model
from AtlasTooling.model_registry import MODEL_REGISTRY, MODEL_CHAIN, registry_entry

_NON_PROVIDER_KEYS = {"provider", "model", "price_in_per_1k", "price_out_per_1k"}

def _build_llm(model_key: str):
    """Instantiate a chat model from a registry entry key via init_chat_model.

    init_chat_model() gives us one return type (BaseChatModel, with a uniform
    .bind_tools()/.invoke() surface) regardless of whether the entry points at
    Bedrock or local Ollama — so the rest of the agent loop never needs to know
    which provider is actually running.
    """
    entry = registry_entry(model_key)
    kwargs = {k: v for k, v in entry.items() if k not in _NON_PROVIDER_KEYS}
    return init_chat_model(model=entry["model"], model_provider=entry["provider"], **kwargs)


def _make_llm(model_key: str | None = None):
    """Create a chat model for the given registry key (default: MODEL_CHAIN[0],
    i.e. the current primary). Speed/cost settings live in model_registry.py —
    edit MODEL_CHAIN there to change which backend Atlas uses."""
    return _build_llm(model_key or MODEL_CHAIN[0])


def _bedrock_creds_present(entry: dict) -> bool:
    """Cheap, free, no-network check that AWS credentials actually resolve for
    this entry's region — catches the common 'Bedrock not configured yet' case
    BEFORE we commit to it. init_chat_model() happily constructs a
    ChatBedrockConverse with no credentials at all (the failure only surfaces
    on the first .invoke(), which would crash mid-stream) so we can't rely on
    construction succeeding as a signal of usability."""
    try:
        import boto3
        return boto3.Session(region_name=entry.get("region_name")).get_credentials() is not None
    except Exception:
        return False


def _select_llm():
    """Walk MODEL_CHAIN in priority order and return (llm, model_key) for the
    first entry that's both budget-clear and actually usable.

    Bedrock entries are skipped — not failed, silently falling through — when:
      - cost_guard says spend is at/above the hard cap or the nuke switch has
        tripped (should_use_bedrock() == False), or
      - no AWS credentials resolve for that entry's region (_bedrock_creds_present)

    Local entries always pass the budget check (priced at 0.0/0.0) and need no
    credential check, so as long as the LAST entry in MODEL_CHAIN is a local
    model, this can never strand the agent with no usable model.
    """
    from AtlasTooling.cost_guard import should_use_bedrock

    last_err = None
    for key in MODEL_CHAIN:
        entry = MODEL_REGISTRY.get(key)
        if entry is None:
            logger.warning(f"MODEL_CHAIN references unknown key '{key}' — skipping")
            continue

        if entry["provider"].startswith("bedrock"):
            if not should_use_bedrock():
                logger.warning(f"Skipping '{key}' — Bedrock budget guard is active (cap reached or nuked)")
                continue
            if not _bedrock_creds_present(entry):
                logger.warning(f"Skipping '{key}' — no AWS credentials resolved for region "
                               f"'{entry.get('region_name')}' (configure AWS creds to enable Bedrock)")
                continue

        try:
            return _build_llm(key), key
        except Exception as e:
            last_err = e
            logger.error(f"Failed to initialize model '{key}' ({e}) — trying next in chain")
            continue

    raise RuntimeError(f"No usable model in MODEL_CHAIN={MODEL_CHAIN} (last error: {last_err})")


_IP_RE      = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_HASH_RE    = re.compile(r'\b[0-9a-fA-F]{32,64}\b')
_CMD_RE     = re.compile(r'(?:(?:/usr|/bin|/sbin|/tmp|C:\\)[^\s",\]]{4,}|(?:powershell|cmd|bash|sh|python|wscript|cscript|mshta|rundll32|regsvr32|certutil|curl|wget)[\w\s\-/\\."\']{4,})', re.IGNORECASE)
_USER_RE    = re.compile(r'(?:user[:\s]+|LINUX\\|NT AUTHORITY\\|DOMAIN\\|account[:\s]+)([^\s",\]]{2,40})', re.IGNORECASE)
_HIVE_TOOLS_SET = {'create_thehive_case', 'create_thehive_alert'}

def _auto_extract_observables(history: list) -> list:
    """
    Scan the last 15 ToolMessages in the conversation and extract IOCs
    (IPs, hashes, commands, users) to auto-populate TheHive observables
    when the model forgot to include them.
    """
    seen: dict[str, dict] = {}  # data → obs dict, deduped

    def _add(dtype: str, data: str, msg: str):
        key = f"{dtype}:{data}"
        if key not in seen and len(data) > 1:
            seen[key] = {"dataType": dtype, "data": data, "message": msg, "ioc": True}

    tool_msgs = [m for m in history if hasattr(m, 'tool_call_id')][-15:]
    for msg in tool_msgs:
        text = msg.content if isinstance(msg.content, str) else json.dumps(msg.content, default=str)
        for ip in _IP_RE.findall(text):
            # Skip loopback and common non-IOC addresses
            if not ip.startswith(("127.", "0.", "255.")):
                _add("ip", ip, "Extracted from graph query result")
        for h in _HASH_RE.findall(text):
            _add("hash", h, "File hash from graph data")
        for cmd in _CMD_RE.findall(text)[:5]:
            cmd = cmd.strip().rstrip('",')
            if len(cmd) > 5:
                _add("process", cmd, "Command/process from graph data")
        for u in _USER_RE.findall(text)[:5]:
            u = u.strip().rstrip('",')
            if len(u) > 1:
                _add("other", u, "User/account from graph data")

    return list(seen.values())[:20]  # cap at 20 observables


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


async def _run_tool_async(tool_name: str, args: dict, tools_map: dict) -> tuple[str, str, str]:
    """Execute a single tool in a thread-pool and return (name, call_id, result_str)."""
    # Scoping controls what the LLM sees — not what can execute. Fall back to
    # the full TOOLS_MAP so a tool called outside its scope still runs rather
    # than silently failing with "Unknown tool".
    t = tools_map.get(tool_name) or TOOLS_MAP.get(tool_name)
    if t is None:
        return tool_name, "", f"❌ Unknown tool: {tool_name}"
    try:
        result = await _asyncio.get_event_loop().run_in_executor(None, lambda: t.invoke(args))
        return tool_name, "", result if isinstance(result, str) else json.dumps(result, default=str)
    except Exception as te:
        logger.error(f"Tool {tool_name} failed: {te}")
        return tool_name, "", f"❌ Error: {str(te)}"


def _make_knowledge_seeker(collections: list[str]):
    """Return a seek_knowledge tool locked to the given collection(s)."""
    from AtlasTooling.llm_tools.RAGSearch import seek_knowledge as _sk
    from langchain_core.tools import StructuredTool
    from pydantic import BaseModel, Field as PField

    if len(collections) == 1:
        col = collections[0]

        class _Single(BaseModel):
            prompt: str = PField(description="search query optimised with security terms")

        def _search(prompt: str) -> str:
            return _sk(collection_name=col, prompt=prompt)

        return StructuredTool.from_function(
            func=_search,
            name="seek_knowledge",
            description=f"retrieve threat-intel or policy information — searches '{col}' only",
            args_schema=_Single,
        )
    else:
        col_desc = " | ".join(f"'{c}'" for c in collections)

        class _Multi(BaseModel):
            prompt: str = PField(description="search query optimised with security terms")
            collection_name: str = PField(description=f"choose from: {col_desc}")

        def _search_multi(prompt: str, collection_name: str) -> str:
            if collection_name not in collections:
                collection_name = collections[0]
            return _sk(collection_name=collection_name, prompt=prompt)

        return StructuredTool.from_function(
            func=_search_multi,
            name="seek_knowledge",
            description=f"retrieve information from the knowledge base — restricted to: {col_desc}",
            args_schema=_Multi,
        )


async def run_agent(
    prompt: str,
    session_id: str,
    rag_collections: list[str] | None = None,
    graph_scope=None,
) -> AsyncGenerator[str, None]:
    """Runs the Atlas agent loop with Neo4j integration."""

    from AtlasTooling.cost_guard import record_usage, extract_usage, MAX_TOKENS_PER_RUN

    llm, model_key = _select_llm()
    run_tokens = 0   # cumulative input+output tokens for THIS user turn — kill switch below
    active_tools = _scope_tools(prompt)

    # If the user pinned specific KB collections, swap in a locked knowledge_seeker
    if rag_collections:
        active_tools = [
            _make_knowledge_seeker(rag_collections) if t.name == "seek_knowledge" else t
            for t in active_tools
        ]
        # Always include the locked seeker even if scoping excluded it (user explicitly chose KB)
        if not any(t.name == "seek_knowledge" for t in active_tools):
            active_tools.append(_make_knowledge_seeker(rag_collections))

    active_tools_map = {t.name: t for t in active_tools}
    llm_with_tools = llm.bind_tools(active_tools)

    history = get_or_create_session(session_id)
    scope_block = _format_graph_scope(graph_scope)
    turn_content = f"/no_think {prompt}"
    if scope_block:
        # Prepended on EVERY turn (not stored once) — the analyst's filter
        # state can change between messages, so each turn carries the live
        # scope rather than relying on a stale snapshot from earlier history.
        turn_content = f"{scope_block}\n\n{turn_content}"
    history.append(HumanMessage(content=turn_content))
    col_note = f" [KB: {rag_collections}]" if rag_collections else ""
    scope_note = f" [scope: {scope_block.splitlines()[-1][:80]}]" if scope_block else ""
    logger.info(f"[{session_id}] User: {prompt[:100]}{col_note}{scope_note}")

    try:
        max_tool_turns  = 10  # rounds allowed — raised for complex multi-step investigations
        max_empty_turns = 3   # how many blank-content retries before giving up
        tool_turns  = 0
        empty_turns = 0
        round_num   = 0       # every LLM invocation, regardless of outcome — keeps
                              # the visible round counter monotonic so the analyst
                              # never sees it jump (e.g. "turn 2" straight to "turn 7")

        while True:
            round_num += 1
            yield _sse("stage", {
                "stage": "reasoning",
                "status": f"thinking (round {round_num} · tool turn {tool_turns + 1}/{max_tool_turns})",
            })

            # Run LLM in executor so it doesn't block the event loop
            response = await _asyncio.get_event_loop().run_in_executor(
                None, lambda: llm_with_tools.invoke(history)
            )
            raw_content = response.content or ""
            logger.info(f"[{session_id}] Response content: {raw_content[:100] if raw_content else 'EMPTY'}")

            # Token ledger — priced via the registry, persisted, checked against
            # the $80 cap/nuke thresholds in cost_guard. Local models are free
            # (price 0/0) so this only ever affects Bedrock spend.
            in_tok, out_tok = extract_usage(response)
            run_tokens += in_tok + out_tok
            record_usage(model_key, in_tok, out_tok)

            yield _sse("stage", {"stage": "reasoning", "status": "done"})

            tool_calls = getattr(response, 'tool_calls', None) or []

            # Per-turn kill switch — a single user message burning more than
            # MAX_TOKENS_PER_RUN tokens (summed across all rounds) gets cut off
            # and forced to synthesize NOW, regardless of how many tool turns
            # remain. Protects against one expensive prompt blowing the budget.
            if run_tokens > MAX_TOKENS_PER_RUN and tool_calls:
                logger.warning(
                    f"[{session_id}] Per-run token ceiling hit "
                    f"({run_tokens} > {MAX_TOKENS_PER_RUN}) — forcing synthesis"
                )
                yield _sse("stage", {
                    "stage": "limit",
                    "status": f"token budget exhausted ({run_tokens} > {MAX_TOKENS_PER_RUN}) — "
                              f"skipping {len(tool_calls)} pending tool call(s), forcing final answer",
                })
                history.append(response)
                # Anthropic/Bedrock require every tool_use to be answered by a
                # tool_result before the next turn — stub these out rather than
                # actually running them, since we're cutting the loop short.
                for tc in tool_calls:
                    history.append(ToolMessage(
                        content="(skipped — per-turn token budget exhausted)",
                        tool_call_id=tc.get("id", "budget_cutoff"),
                    ))
                history.append(HumanMessage(
                    content="/no_think Token budget for this turn is exhausted. "
                            "Answer now with what you have — do not call any more tools."
                ))
                tool_turns = max_tool_turns  # also stops further tool rounds below
                continue

            if tool_calls:
                tool_turns += 1
                round_ai_idx = len(history)   # mark where this round starts in history
                history.append(response)
                yield _sse("stage", {
                    "stage": "tools",
                    "status": f"executing {len(tool_calls)} tool(s)"
                })
                logger.info(f"[{session_id}] Tool calls: {[tc.get('name') for tc in tool_calls]}")

                # Announce all tool calls immediately
                parsed_calls = []
                for tool_call in tool_calls:
                    tool_name = tool_call.get("name", "unknown")
                    args = tool_call.get("arguments") or tool_call.get("args") or {}
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except Exception:
                            args = {}
                    call_id = tool_call.get("id", f"call_{tool_turns}_{tool_name}")
                    parsed_calls.append((tool_name, args, call_id))
                    yield _sse("tool_call", {"name": tool_name, "args": args})

                # Auto-enrich TheHive calls that arrive with empty or malformed observables.
                # The model sometimes passes a list of plain strings instead of dicts,
                # or passes nothing at all — in both cases inject from history.
                for i, (name, args, cid) in enumerate(parsed_calls):
                    if name in _HIVE_TOOLS_SET:
                        raw_obs = args.get("observables") or []
                        valid_obs = [o for o in raw_obs if isinstance(o, dict)] if isinstance(raw_obs, list) else []
                        if not valid_obs:
                            auto_obs = _auto_extract_observables(history)
                            if auto_obs:
                                args = dict(args, observables=auto_obs)
                                parsed_calls[i] = (name, args, cid)
                                logger.info(f"[{session_id}] Auto-injected {len(auto_obs)} observables into {name}")

                # Execute ALL tools concurrently
                tasks = [_run_tool_async(name, args, active_tools_map) for name, args, _ in parsed_calls]
                results = await _asyncio.gather(*tasks)

                # Process results in original order
                for (tool_name, args, call_id), (_, __, result_str) in zip(parsed_calls, results):
                    # Truncate to 2000 chars — reduced from 3000 to save context.
                    # Compaction below will further shrink prior rounds to 600 chars
                    # once the model has consumed them, so the cumulative history
                    # cost stays flat regardless of how many rounds run.
                    if len(result_str) > 2000:
                        result_str = result_str[:2000] + "\n[...truncated]"
                    summary = result_str[:500] + "…" if len(result_str) > 500 else result_str
                    yield _sse("tool_result", {"name": tool_name, "summary": summary})
                    logger.info(f"[{session_id}] ✅ {tool_name} done")

                    # Report download event — fired for both report tools
                    if tool_name in ("generate_threat_report", "create_soc_report"):
                        try:
                            result_data = json.loads(result_str.replace("\n[...truncated]","")) if isinstance(result_str, str) else {}
                            if isinstance(result_data, dict) and result_data.get("status") == "success":
                                pdf_filename = result_data.get("filename", "")
                                if pdf_filename:
                                    yield _sse("report", {
                                        "filename": pdf_filename,
                                        "url":      f"/report/download/{pdf_filename}",
                                        "message":  result_data.get("message", "Report ready"),
                                    })
                                    logger.info(f"[{session_id}] Report ready: {pdf_filename}")
                        except Exception as re_err:
                            logger.warning(f"[{session_id}] Could not parse report result: {re_err}")

                    history.append(ToolMessage(content=result_str, tool_call_id=call_id))

                # Compact tool results from ALL rounds prior to this one.
                # The model has already used those results; shrinking them now
                # keeps the context window flat as rounds accumulate.
                _compact_history_tool_msgs(history, keep_from_idx=round_ai_idx)

                yield _sse("stage", {"stage": "tools", "status": "all tools completed"})

                # If we hit the tool-turn cap, force a final answer
                if tool_turns >= max_tool_turns:
                    logger.warning(f"[{session_id}] Hit max tool turns ({max_tool_turns}) — forcing synthesis")
                    yield _sse("stage", {
                        "stage": "limit",
                        "status": f"reached the {max_tool_turns}-tool-turn cap — forcing final synthesis now",
                    })
                    history.append(HumanMessage(
                        content="/no_think You have gathered enough data. Now write a complete analysis of everything you found. Do not call any more tools."
                    ))
                continue

            # ── No tool calls — this is the final answer ──────────────────────
            # Strip think tags before checking emptiness
            clean_text = _strip_emojis(_strip_think(raw_content).strip())

            if not clean_text:
                empty_turns += 1
                logger.warning(f"[{session_id}] Empty synthesis (attempt {empty_turns}/{max_empty_turns})")
                yield _sse("stage", {
                    "stage": "retry",
                    "status": f"model returned no text — retrying ({empty_turns}/{max_empty_turns})",
                })
                if empty_turns >= max_empty_turns:
                    yield _sse("error", {"message": "Model produced no output after retries."})
                    break
                # Push a stronger re-prompt
                history.append(response)
                history.append(HumanMessage(
                    content="/no_think IMPORTANT: You must respond now with your analysis. Do not think — just write your answer in plain text."
                ))
                continue

            yield _sse("stage", {"stage": "synthesis", "status": "generating response"})

            logger.info(f"[{session_id}] Final response: {len(clean_text)} chars")

            # Stream in word-sized chunks instead of char-by-char
            words = clean_text.split(" ")
            for i, word in enumerate(words):
                chunk = word if i == len(words) - 1 else word + " "
                yield _sse("token", {"char": chunk})

            yield _sse("response", {"text": clean_text})

            # Auto-deploy workflow only if that tool was called this turn
            tools_called_this_turn = [
                tc.get("name") for msg in history[-20:]
                if hasattr(msg, "tool_calls")
                for tc in (msg.tool_calls or [])
            ]
            if "create_shuffle_workflow" in tools_called_this_turn:
                workflow_yaml = _extract_workflow_yaml(clean_text)
                if workflow_yaml:
                    logger.info(f"[{session_id}] Deploying workflow (tool was called)")
                    deploy_result = deploy_yaml_to_shuffle(workflow_yaml)
                    yield _sse("deploy", {"result": deploy_result})

            history.append(response)
            break

    except Exception as exc:
        logger.exception(f"[{session_id}] Agent error: {exc}")
        yield _sse("error", {"message": str(exc)})

    finally:
        # Persist session to disk so it survives restarts and is accessible from other clients
        try:
            _save_session(session_id, history)
        except Exception:
            pass
        yield _sse("done", {})


# ── Update the non-streaming endpoint too ──────────────────────

@app.post("/api/chat")
async def chat(req: PromptRequest):
    """Main Atlas endpoint with streaming or JSON response."""
    if req.stream:
        return StreamingResponse(
            run_agent(req.prompt, req.session_id, req.rag_collections, req.graph_scope),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    # ── Non-streaming: collect full response ────────────────────
    from AtlasTooling.cost_guard import record_usage, extract_usage

    llm, model_key = _select_llm()

    active_tools = _scope_tools(req.prompt)
    llm_with_tools = llm.bind_tools(active_tools)

    history = get_or_create_session(req.session_id)
    scope_block = _format_graph_scope(req.graph_scope)
    turn_content = f"/no_think {req.prompt}"
    if scope_block:
        turn_content = f"{scope_block}\n\n{turn_content}"
    history.append(HumanMessage(content=turn_content))

    tool_calls_log = []
    max_iterations = 10
    iteration = 0
    final_text = ""

    try:
        while iteration < max_iterations:
            iteration += 1
            logger.info(f"[{req.session_id}] Iteration {iteration}")
            
            response = llm_with_tools.invoke(history)
            logger.info(f"[{req.session_id}] Response content: {str(response.content)[:100] if response.content else 'EMPTY'}")

            in_tok, out_tok = extract_usage(response)
            record_usage(model_key, in_tok, out_tok)

            # Extract tool calls
            tool_calls = getattr(response, 'tool_calls', None) or []

            if tool_calls:
                round_ai_idx = len(history)
                history.append(response)
                logger.info(f"[{req.session_id}] Found {len(tool_calls)} tool calls")

                for tc in tool_calls:
                    tool_name = tc.get("name", "unknown")
                    args = tc.get("arguments") or tc.get("args") or {}

                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except:
                            args = {}

                    # Auto-enrich TheHive calls with missing or malformed observables
                    if tool_name in _HIVE_TOOLS_SET:
                        raw_obs = args.get("observables") or []
                        valid_obs = [o for o in raw_obs if isinstance(o, dict)] if isinstance(raw_obs, list) else []
                        if not valid_obs:
                            auto_obs = _auto_extract_observables(history)
                            if auto_obs:
                                args["observables"] = auto_obs
                                logger.info(f"[{req.session_id}] Auto-injected {len(auto_obs)} observables into {tool_name}")

                    tool = TOOLS_MAP.get(tool_name) or TOOLS_MAP.get(tool_name)
                    if tool:
                        try:
                            result = tool.invoke(args)
                            logger.info(f"[{req.session_id}] ✅ {tool_name} success")
                        except Exception as te:
                            result = f"❌ Error: {str(te)}"
                            logger.error(f"[{req.session_id}] {tool_name} failed: {te}")
                    else:
                        result = f"❌ Unknown tool: {tool_name}"
                        logger.error(f"[{req.session_id}] Tool not found: {tool_name}")

                    tool_calls_log.append({"tool": tool_name, "args": args})

                    result_str = result if isinstance(result, str) else json.dumps(result, default=str)
                    if len(result_str) > 2000:
                        result_str = result_str[:2000] + "\n[...truncated]"
                    history.append(ToolMessage(
                        content=result_str,
                        tool_call_id=tc.get("id", f"call_{iteration}"),
                    ))

                _compact_history_tool_msgs(history, keep_from_idx=round_ai_idx)
                continue

            # ── Final answer (no more tool calls) ──────────────────
            final_text = _strip_emojis(_strip_think(response.content)) if response.content else ""
            
            if not final_text.strip():
                final_text = "No response generated from model. Please check the logs."
            
            logger.info(f"[{req.session_id}] Final response ({len(final_text)} chars)")
            history.append(response)
            break

    except Exception as exc:
        logger.exception(f"[{req.session_id}] Agent error: {exc}")
        final_text = f"Error: {str(exc)}"

    workflow_yaml = _extract_workflow_yaml(final_text)
    deploy_info = None
    if workflow_yaml:
        logger.info(f"[{req.session_id}] Deploying workflow")
        deploy_info = deploy_yaml_to_shuffle(workflow_yaml)

    return {
        "response":    final_text,
        "session_id":  req.session_id,
        "tool_calls":  tool_calls_log,
        "deploy":      deploy_info,
        "timestamp":   datetime.now().isoformat(),
    }


@app.post("/neo4j/query")
async def neo4j_query(req: Neo4jQueryRequest):
    """Direct Neo4j Cypher query endpoint for the graph UI.
    Returns rows + extracted nodes/relationships so the canvas renderer
    can visualise nodes without needing the bridge-neo4j proxy.
    """
    if not neo4j_driver:
        return {"rows": [], "nodes": [], "relationships": [], "error": "Neo4j not connected"}
    try:
        with neo4j_driver.session() as session:
            result = session.run(req.query, req.params or {})

            rows, nodes, relationships = [], [], []
            seen_node_ids: set = set()

            for record in result:
                row: dict = {}
                for key, val in record.items():
                    if hasattr(val, "labels"):          # Neo4j Node
                        nid = str(val.element_id)
                        if nid not in seen_node_ids:
                            seen_node_ids.add(nid)
                            nodes.append({
                                "id":     nid,
                                "labels": list(val.labels),
                                **dict(val.items()),
                            })
                        row[key] = {"id": nid, "labels": list(val.labels), **dict(val.items())}
                    elif hasattr(val, "type") and hasattr(val, "start_node"):  # Relationship
                        relationships.append({
                            "id":    str(val.element_id),
                            "from":  str(val.start_node.element_id),
                            "to":    str(val.end_node.element_id),
                            "label": val.type,
                            **dict(val.items()),
                        })
                        row[key] = {"type": val.type, **dict(val.items())}
                    else:
                        row[key] = val
                rows.append(row)

        return {"rows": rows, "nodes": nodes, "relationships": relationships}
    except Exception as e:
        logger.error(f"Neo4j query error: {e}")
        return {"rows": [], "nodes": [], "relationships": [], "error": str(e)}

# ── Reverse-engineering service proxy ──────────────────────────────────────────
# Keeps the dashboard same-origin (works across PCs) by forwarding /re/* to the
# RE microservice on port 5055 instead of the browser calling it cross-origin.
import os as _os
RE_API_URL = _os.getenv("RE_API_URL", "http://127.0.0.1:5055").rstrip("/")

@app.get("/re/indicators")
async def re_indicators_proxy():
    import httpx
    try:
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.get(f"{RE_API_URL}/indicators")
            return r.json()
    except Exception as e:
        return {"error": f"RE service unreachable: {e}", "files": [], "count": 0}

@app.post("/re/triage")
async def re_triage_proxy(req: dict):
    import httpx
    try:
        async with httpx.AsyncClient(timeout=120) as c:
            r = await c.post(f"{RE_API_URL}/triage", json=req)
            return r.json()
    except Exception as e:
        return {"error": f"RE service unreachable: {e}"}

@app.post("/re/upload")
async def re_upload_proxy(file: UploadFile = File(...)):
    """Forward a dropped/selected file to the RE service so the dashboard stays
    same-origin (works across PCs). The sample is stored, never executed."""
    import httpx
    try:
        content = await file.read()
        files = {"file": (file.filename or "sample", content,
                          file.content_type or "application/octet-stream")}
        async with httpx.AsyncClient(timeout=300) as c:
            r = await c.post(f"{RE_API_URL}/upload", files=files)
            return r.json()
    except Exception as e:
        return {"error": f"RE service unreachable: {e}"}

# ── Deep static analysis (Ghidra) proxy ───────────────────────────────────────
# Phase 2 of the RE module. The heavy /analyze job runs on the RE service; these
# just forward. GET helpers pass filename/sha/function through unchanged.

async def _re_get(path: str, params: dict):
    import httpx
    clean = {k: v for k, v in params.items() if v is not None}
    try:
        async with httpx.AsyncClient(timeout=60) as c:
            r = await c.get(f"{RE_API_URL}{path}", params=clean)
            return r.json()
    except Exception as e:
        return {"error": f"RE service unreachable: {e}"}

@app.post("/re/analyze")
async def re_analyze_proxy(req: dict):
    import httpx
    try:
        async with httpx.AsyncClient(timeout=60) as c:
            r = await c.post(f"{RE_API_URL}/analyze", json=req)
            return r.json()
    except Exception as e:
        return {"error": f"RE service unreachable: {e}"}

@app.get("/re/analyze/status")
async def re_status_proxy(filename: str = None, sha: str = None):
    return await _re_get("/analyze/status", {"filename": filename, "sha": sha})

@app.get("/re/analysis")
async def re_analysis_proxy(filename: str = None, sha: str = None):
    return await _re_get("/analysis", {"filename": filename, "sha": sha})

@app.get("/re/analysis/summary")
async def re_analysis_summary_proxy(filename: str = None, sha: str = None):
    return await _re_get("/analysis/summary", {"filename": filename, "sha": sha})

@app.get("/re/analysis/syscalls")
async def re_analysis_syscalls_proxy(filename: str = None, sha: str = None):
    return await _re_get("/analysis/syscalls", {"filename": filename, "sha": sha})

@app.get("/re/analysis/memorymap")
async def re_analysis_memorymap_proxy(filename: str = None, sha: str = None):
    return await _re_get("/analysis/memorymap", {"filename": filename, "sha": sha})

@app.get("/re/analysis/capabilities")
async def re_analysis_capabilities_proxy(filename: str = None, sha: str = None):
    return await _re_get("/analysis/capabilities", {"filename": filename, "sha": sha})

@app.get("/re/analysis/decompile")
async def re_analysis_decompile_proxy(filename: str = None, sha: str = None,
                                      function: str = None):
    return await _re_get("/analysis/decompile",
                         {"filename": filename, "sha": sha, "function": function})


@app.post("/reset")
async def reset_session(req: ResetRequest):
    """Clear conversation history for a session."""
    sessions[req.session_id] = [SystemMessage(content=SYSTEM_PROMPT)]
    # Wipe persisted file so the reset survives restart
    try:
        _session_path(req.session_id).unlink(missing_ok=True)
    except Exception:
        pass
    logger.info(f"Session {req.session_id} reset")
    return {"status": "ok", "session_id": req.session_id}

@app.get("/sessions/{session_id}/history")
async def get_history(session_id: str):
    """Return conversation history."""
    history = sessions.get(session_id, [])
    turns = sum(1 for m in history if isinstance(m, HumanMessage))
    return {"session_id": session_id, "turns": turns, "messages": len(history)}

@app.get("/api/sessions")
async def api_list_sessions():
    """List all persisted sessions (newest-first) for cross-device session loading."""
    return {"sessions": _list_all_sessions()}

@app.get("/api/sessions/{session_id}/messages")
async def api_session_messages(session_id: str):
    """Return display-ready (human/AI) messages for a session."""
    return {"session_id": session_id, "messages": _session_display_messages(session_id)}

class DisplaySyncRequest(BaseModel):
    messages: list
    updated: float | None = None

@app.post("/api/sessions/{session_id}/display")
async def api_sync_display(session_id: str, req: DisplaySyncRequest):
    """Accept display messages from the browser — called on page load and after each turn.
    This is the primary way sessions become visible to other devices."""
    _save_display(session_id, req.messages, req.updated)
    return {"status": "ok", "session_id": session_id, "count": len(req.messages)}

REPORT_DIR = Path("/tmp/atlas_reports")

@app.get("/report/list")
async def list_reports():
    """List all generated PDF reports."""
    if not REPORT_DIR.exists():
        return {"reports": []}
    reports = []
    for f in sorted(REPORT_DIR.glob("*.pdf"), key=lambda x: x.stat().st_mtime, reverse=True):
        reports.append({
            "filename": f.name,
            "url":      f"/report/download/{f.name}",
            "size_kb":  round(f.stat().st_size / 1024, 1),
            "created":  datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
        })
    return {"reports": reports[:50]}

@app.get("/report/download/{filename}")
async def download_report(filename: str):
    """Download a generated PDF report."""
    # Sanitize — only allow safe characters, must end in .pdf
    if not re.match(r'^[a-zA-Z0-9_\-\.]+\.pdf$', filename):
        raise HTTPException(status_code=400, detail="Invalid filename")
    filepath = REPORT_DIR / filename
    if not filepath.exists():
        raise HTTPException(status_code=404, detail=f"Report not found: {filename}")
    return FileResponse(
        path=str(filepath),
        filename=filename,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

# ── Knowledge Base endpoints ──────────────────────────────────────────────────

from qdrant_client import QdrantClient
from qdrant_client.models import Distance, VectorParams, PointStruct
from AtlasTooling.llm_tools.RAGSearch import model as _embed_model
import uuid as _uuid
import re as _re

_qdrant = QdrantClient(url=os.getenv("QDRANT_URL", "http://localhost:6333"))
_EMBED_DIM = 768  # all-mpnet-base-v2


def _chunk_markdown(text: str, max_chunk: int = 900) -> list[dict]:
    """Split markdown into chunks by headers then paragraphs."""
    chunks: list[dict] = []
    header_stack: list[str] = []
    current_lines: list[str] = []

    def _flush(header: str, lines: list[str]):
        body = "\n".join(lines).strip()
        if not body:
            return
        # If chunk is large, split further on paragraph breaks
        if len(body) > max_chunk:
            paragraphs = _re.split(r'\n{2,}', body)
            buffer = ""
            for para in paragraphs:
                para = para.strip()
                if not para:
                    continue
                if len(buffer) + len(para) > max_chunk and buffer:
                    chunks.append({"header": header, "text": buffer.strip()})
                    buffer = para
                else:
                    buffer = (buffer + "\n\n" + para).strip() if buffer else para
            if buffer:
                chunks.append({"header": header, "text": buffer.strip()})
        else:
            chunks.append({"header": header, "text": body})

    for line in text.splitlines():
        hm = _re.match(r'^(#{1,6})\s+(.*)', line)
        if hm:
            _flush(" > ".join(header_stack) if header_stack else "", current_lines)
            current_lines = []
            level = len(hm.group(1))
            title = hm.group(2).strip()
            # Trim header stack to current level
            header_stack = header_stack[:level - 1] + [title]
        else:
            current_lines.append(line)

    _flush(" > ".join(header_stack) if header_stack else "", current_lines)
    return chunks


class KbIngestRequest(BaseModel):
    markdown: str
    collection_name: str
    source_name: str = "manual_ingest"


@app.get("/kb/collections")
async def kb_collections():
    """Return all Qdrant collections."""
    try:
        cols = _qdrant.get_collections().collections
        return {"collections": [c.name for c in cols]}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/kb/ingest")
async def kb_ingest(req: KbIngestRequest):
    """Chunk markdown, embed with local sentence-transformer, upsert to Qdrant."""
    if not req.markdown.strip():
        raise HTTPException(status_code=400, detail="Empty markdown")
    if not _re.match(r'^[a-zA-Z0-9_\-]+$', req.collection_name):
        raise HTTPException(status_code=400, detail="Invalid collection name (a-z 0-9 _ - only)")

    # Ensure collection exists with correct vector config
    existing = {c.name for c in _qdrant.get_collections().collections}
    if req.collection_name not in existing:
        _qdrant.create_collection(
            collection_name=req.collection_name,
            vectors_config=VectorParams(size=_EMBED_DIM, distance=Distance.COSINE),
        )
        logger.info(f"Created collection: {req.collection_name}")

    chunks = _chunk_markdown(req.markdown)
    if not chunks:
        raise HTTPException(status_code=400, detail="No content chunks found in markdown")

    ingested_at = datetime.utcnow().isoformat()
    points = []
    for i, chunk in enumerate(chunks):
        full_text = f"{chunk['header']}\n\n{chunk['text']}".strip() if chunk['header'] else chunk['text']
        vector = _embed_model.encode(full_text).tolist()
        points.append(PointStruct(
            id=str(_uuid.uuid4()),
            vector=vector,
            payload={
                "text": full_text,
                "header": chunk["header"],
                "chunk_index": i,
                "source": req.source_name,
                "ingested_at": ingested_at,
                "collection": req.collection_name,
            },
        ))

    _qdrant.upsert(collection_name=req.collection_name, points=points)
    logger.info(f"Ingested {len(points)} chunks into '{req.collection_name}'")

    return {
        "status": "success",
        "collection": req.collection_name,
        "chunks_ingested": len(points),
        "chunk_preview": [{"header": c["header"], "preview": c["text"][:120]} for c in chunks],
    }


@app.get("/health")
async def health():
    neo4j_status = "connected" if neo4j_driver else "disconnected"
    return {
        "status": "ok",
        "service": "Atlas SOC Analyst API",
        "version": "3.0",
        "neo4j": neo4j_status,
    }


# ── Dashboard endpoints ────────────────────────────────────────────────────────

@app.get("/dashboard/health")
async def dashboard_health():
    import time
    import asyncio
    import httpx

    async def ping(service_id: str, url: str, verify_ssl: bool = True, auth=None):
        t0 = time.monotonic()
        try:
            async with httpx.AsyncClient(timeout=3.0, verify=verify_ssl) as client:
                kw = {"auth": auth} if auth else {}
                r = await client.get(url, **kw)
                latency = round((time.monotonic() - t0) * 1000)
                up = r.status_code < 500
                return service_id, {"status": "up" if up else "down",
                                    "latency_ms": latency, "code": r.status_code}
        except Exception as e:
            return service_id, {"status": "down", "latency_ms": None,
                                "error": str(e)[:80]}

    # Load SOAR config from .env at request time so changes take effect without restart
    import os
    from pathlib import Path as _P
    try:
        from dotenv import dotenv_values as _dev
        _env = _dev(_P(__file__).parent / "AtlasTooling" / ".env")
    except Exception:
        _env = {}
    shuffle_url  = os.environ.get("SHUFFLE_BASE_URL", _env.get("SHUFFLE_BASE_URL") or "http://localhost:5001")
    thehive_url  = os.environ.get("THEHIVE_URL", _env.get("THEHIVE_URL") or "https://localhost:5443")
    scanner_url  = os.environ.get("SCANNER_API_URL", _env.get("SCANNER_API_URL") or "http://127.0.0.1:5000")
    shuffle_key  = os.environ.get("SHUFFLE_API_KEY", _env.get("SHUFFLE_API_KEY") or "")

    checks = await asyncio.gather(
        ping("atlas_backend", "http://localhost:5500/health"),
        ping("neo4j",         NEO4J_HTTP_URL),
        ping("qdrant",        os.getenv("QDRANT_URL", "http://localhost:6333").rstrip("/") + "/healthz"),
        ping("rabbitmq",      f"{RABBITMQ_MANAGEMENT_URL}/api/overview",
             auth=(os.getenv("RABBITMQ_USER", "guest"), os.getenv("RABBITMQ_PASSWORD", "guest"))),
        ping("ollama",        f"{OLLAMA_URL}/api/tags"),
        ping("neo4j_bridge",  "http://localhost:8000/health"),
        ping("ai_ui",         "http://localhost:5500"),
        ping("kb_control",    "http://localhost:8001"),
        # SOAR services
        ping("shuffle",       f"{shuffle_url}/api/v1/workflows",
             verify_ssl=False,
             auth=("", shuffle_key) if shuffle_key else None),
        ping("thehive",       f"{thehive_url}/api/health",   verify_ssl=False),
        ping("scanner",       f"{scanner_url}/health"),
    )
    services = {sid: info for sid, info in checks}

    # Annotate Shuffle with its configured URL so the frontend can link to it
    services["shuffle"]["url"] = shuffle_url
    services["thehive"]["url"] = thehive_url
    services["kb_control"]["url"] = "http://localhost:8001"

    try:
        cols = _qdrant.get_collections()
        services["qdrant"]["collections"] = len(cols.collections)
    except Exception:
        pass

    return {"services": services, "active_sessions": len(sessions)}


@app.get("/dashboard/budget")
async def dashboard_budget():
    """Live Bedrock spend ledger — total cost vs. the $80 cap, soft/hard/nuke
    thresholds, and per-model breakdown — plus model-chain order and whether
    Bedrock credentials (the AWS_BEARER_TOKEN_BEDROCK bearer token, never the
    value itself) are present. Used by the dashboard's AWS panel so spend and
    auth status are visible at a glance."""
    import os
    from AtlasTooling.cost_guard import budget_status
    from AtlasTooling.model_registry import MODEL_CHAIN, registry_entry

    status = budget_status()
    status["model_chain"] = MODEL_CHAIN

    bedrock_entry = next(
        (registry_entry(k) for k in MODEL_CHAIN if registry_entry(k)["provider"].startswith("bedrock")),
        None,
    )
    status["bedrock_credentials"] = {
        "bearer_token_configured": bool(os.environ.get("AWS_BEARER_TOKEN_BEDROCK")),
        "region": bedrock_entry.get("region_name") if bedrock_entry else None,
        "model": bedrock_entry.get("model") if bedrock_entry else None,
    }
    return status


@app.get("/dashboard/queues")
async def dashboard_queues():
    import httpx
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.get(
                f"{RABBITMQ_MANAGEMENT_URL}/api/queues",
                auth=(os.getenv("RABBITMQ_USER", "guest"), os.getenv("RABBITMQ_PASSWORD", "guest")),
            )
            r.raise_for_status()
            queues = []
            for q in r.json():
                stats = q.get("message_stats", {})
                queues.append({
                    "name":                      q.get("name"),
                    "messages_ready":            q.get("messages_ready", 0),
                    "messages_unacknowledged":   q.get("messages_unacknowledged", 0),
                    "consumers":                 q.get("consumers", 0),
                    "publish_rate":              round(stats.get("publish_details", {}).get("rate", 0), 2),
                    "deliver_rate":              round(stats.get("deliver_get_details", {}).get("rate", 0), 2),
                })
        return {"queues": queues}
    except Exception as e:
        return {"queues": [], "error": str(e)}


@app.get("/dashboard/logs/{service}")
async def dashboard_logs(service: str, lines: int = 120):
    import asyncio
    ALLOWED = {
        "atlas_backend", "ollama", "bridge_neo4j", "c1_router",
        "c2_node_create", "c3_node_update", "c4_snapshot",
        "c5_fingerprint", "suricata_consumer", "kb_control",
        "docker_compose",
    }
    if service not in ALLOWED:
        raise HTTPException(status_code=400, detail="Unknown service")

    log_path = Path(f"/tmp/atlas_logs/{service}.log")
    if not log_path.exists():
        return {"exists": False, "lines": []}

    try:
        proc = await asyncio.create_subprocess_exec(
            "tail", "-n", str(lines), str(log_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        content = stdout.decode("utf-8", errors="replace")
        return {"exists": True, "service": service, "lines": content.splitlines()}
    except Exception as e:
        return {"exists": True, "lines": [], "error": str(e)}


@app.get("/dashboard/ollama")
async def dashboard_ollama():
    import httpx
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            tags_r = await client.get(f"{OLLAMA_URL}/api/tags")
            tags_r.raise_for_status()
            avail = tags_r.json().get("models", [])
            try:
                ps_r   = await client.get(f"{OLLAMA_URL}/api/ps")
                running = ps_r.json().get("models", []) if ps_r.status_code == 200 else []
            except Exception:
                running = []
        return {
            "available": [{"name": m.get("name"), "size": m.get("size")} for m in avail],
            "running":   [{"name": m.get("name"), "model": m.get("model")} for m in running],
        }
    except Exception as e:
        return {"available": [], "running": [], "error": str(e)}


# ── Ai-UI static dashboard ────────────────────────────────────────────────────
# Mounted last so it only catches requests that don't match an API route above —
# serves index.html, app.js, styles.css, etc. straight from the same port/process.
_AI_UI_DIR = Path(__file__).resolve().parents[2] / "interfaces" / "dashboard"
if (_AI_UI_DIR / "index.html").is_file():
    app.mount("/", StaticFiles(directory=_AI_UI_DIR, html=True), name="ai_ui")

# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("callbackWrapper:app", host="0.0.0.0", port=5500, reload=False)