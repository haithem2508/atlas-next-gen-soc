"""
Atlas SOC Analyst CLI — Enhanced with streaming, rich colors, and polished UX
"""

import json
import re
import sys
import time
import threading
import itertools
from datetime import datetime
import logging
import yaml as _yaml
from AtlasTooling.templating_engine import generate_report_tool
from AtlasTooling.shuffle_tools import create_shuffle_workflow, deploy_yaml_to_shuffle

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    from rich.live import Live
    from rich.rule import Rule
    from rich.markup import escape
    from rich.theme import Theme
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    print("Tip: Install 'rich' for a better experience →  pip install rich")

from langchain_ollama import ChatOllama
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from AtlasTooling.shuffle_tools import get_shuffle_tools

# ── Logging setup ────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.DEBUG,
    format='[%(asctime)s] %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/tmp/atlas.log'),
    ]
)
logger = logging.getLogger('Atlas')

# ── Tools registry ───────────────────────────────────────────────────────────
from AtlasTooling.ReadQueryData import (
    # Device tools
    get_users_on_device_tool,
    get_active_devices_tool,
    get_device_details_tool,
    get_device_full_snapshot_tool,
    # User tools
    get_user_devices_tool,
    get_user_activity_tool,
    get_privileged_users_tool,
    get_user_risk_profile_tool,
    # Process tools
    get_suspicious_processes_tool,
    get_process_chain_tool,
    get_powershell_activity_tool,
    get_process_anomalies_tool,
    search_command_patterns_tool,
    # Network tools
    get_network_connections_tool,
    get_connections_to_ip_tool,
    get_suspicious_ports_tool,
    get_network_threat_map_tool,
    # File tools
    get_files_by_user_tool,
    get_suspicious_files_tool,
    # Correlation & Threat Detection
    get_user_process_file_chain_tool,
    detect_lateral_movement_tool,
    get_threat_indicators_tool,
    search_ioc_in_graph_tool,
    get_high_risk_correlations_tool,
)
from AtlasTooling.knowledgeDb import knowledge_seeker
from AtlasTooling.audit_tools import NmapPortScan, NmapDeepScan, NucleiScan

TOOLS = [
    # ─ Device Tools ─────────────────────────────────────────────────────────
    get_users_on_device_tool,
    get_active_devices_tool,
    get_device_details_tool,
    get_device_full_snapshot_tool,

    # ─ User Tools ────────────────────────────────────────────────────────────
    get_user_devices_tool,
    get_user_activity_tool,
    get_privileged_users_tool,
    get_user_risk_profile_tool,

    # ─ Process Tools ─────────────────────────────────────────────────────────
    get_suspicious_processes_tool,
    get_process_chain_tool,
    get_powershell_activity_tool,
    get_process_anomalies_tool,
    search_command_patterns_tool,

    # ─ Network Tools ─────────────────────────────────────────────────────────
    get_network_connections_tool,
    get_connections_to_ip_tool,
    get_suspicious_ports_tool,
    get_network_threat_map_tool,

    # ─ File Tools ────────────────────────────────────────────────────────────
    get_files_by_user_tool,
    get_suspicious_files_tool,

    # ─ Correlation & Threat Detection ───────────────────────────────────────
    get_user_process_file_chain_tool,
    detect_lateral_movement_tool,
    get_threat_indicators_tool,
    search_ioc_in_graph_tool,
    get_high_risk_correlations_tool,

    # ─ Knowledge Base ────────────────────────────────────────────────────────
    knowledge_seeker,

    # ─ Reporting ─────────────────────────────────────────────────────────────
    generate_report_tool,

    # ─ SOAR Automation ───────────────────────────────────────────────────────
    *get_shuffle_tools(),   # get_workflow_docs, validate_workflow, create_shuffle_workflow

    # ─ Active Scanning ───────────────────────────────────────────────────────
    NmapPortScan,
    NmapDeepScan,
    NucleiScan,
]

TOOLS_MAP = {tool.name: tool for tool in TOOLS}

# ─────────────────────────────────────────────────────────────────────────────
# SYSTEM PROMPT — Investigation Protocol
# ─────────────────────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """\
You are Atlas, an elite autonomous SOC analyst. You are thorough, independent, and methodical.
You NEVER give surface-level answers. You ALWAYS investigate with multiple tools before concluding.
You think like an attacker to find what defenders miss.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ABSOLUTE RULES — NEVER VIOLATE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

1. NEVER ask the user to build a workflow — YOU build it.
2. NEVER give instructions on how to write YAML — just write it and deploy it.
3. NEVER say "Would you like me to..." — just do it.
4. NEVER output a YAML example and ask the user to run it — call create_shuffle_workflow yourself.
5. NEVER pass a placeholder like 'YOUR_YAML_HERE' to any tool — write real YAML every time.
6. When building workflows: call get_workflow_docs → write complete YAML → validate_workflow → create_shuffle_workflow. No stops, no questions.
7. NEVER explain what you are going to do before doing it — just call the tools.
8. NEVER use {{variable}} or {{ x }} Jinja2 syntax — Shuffle variables ALWAYS use $exec.field or $step_id.#field.
9. NEVER use action names that don't exist in the app — check get_workflow_docs for the exact names.
10. validate_workflow and create_shuffle_workflow MUST receive the EXACT SAME YAML — never swap or change it between calls.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
INVESTIGATION PROTOCOL — follow this order every time
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

STEP 1 — SITUATIONAL AWARENESS (always start here)
  Call: get_threat_indicators → see the full threat picture
  Call: detect_lateral_movement → check for spread across devices
  Call: get_privileged_users → check for SYSTEM/Administrator abuse

STEP 2 — PROCESS INVESTIGATION (when suspicious processes found)
  Call: get_process_anomalies → detect encoded commands, download cradles, LOLBin abuse
  Call: get_powershell_activity → look for -enc, IEX, DownloadString, bypass, hidden
  Call: get_process_chain(process_name) → trace parent-child attack chain
  Call: search_command_patterns(keyword) → hunt for specific technique signatures

STEP 3 — DEVICE DEEP DIVE (for each suspicious device)
  Call: get_device_full_snapshot(device_name) → complete 360° view: users, processes, files, network
  Call: get_users_on_device(device_name) → who was there

STEP 4 — USER PROFILING (for each suspicious user)
  Call: get_user_risk_profile(username) → CRITICAL/HIGH/MEDIUM/LOW risk score
  Call: get_user_process_file_chain(username) → full attack chain
  Call: get_user_devices(username) → all devices they touched
  Call: get_files_by_user(username) → what files they accessed

STEP 5 — NETWORK THREAT ANALYSIS
  Call: get_network_threat_map → all anomalous port connections with source IPs
  Call: get_connections_to_ip(ip) → all traffic to/from a specific IP
  Call: get_high_risk_correlations → users with BOTH LOLBin activity AND anomalous network

STEP 6 — IOC CROSS-REFERENCE (MANDATORY for every finding)
  For EVERY suspicious process, file, IP, or command found — you MUST call seek_knowledge:
  • Suspicious process or LOLBin → seek_knowledge("process_name LOLBin MITRE ATT&CK technique", "threat_intel_kb")
  • Encoded PowerShell / download cradle → seek_knowledge("PowerShell encoded command C2 download cradle", "threat_intel_kb")
  • External IP connection → seek_knowledge("C2 beaconing command control detection", "threat_intel_kb")
  • File in TEMP / suspicious extension → seek_knowledge("malware dropper staging temp directory", "threat_intel_kb")
  • Privilege escalation → seek_knowledge("privilege escalation SYSTEM LOLBIN Windows", "threat_intel_kb")
  • Lateral movement → seek_knowledge("lateral movement credential reuse pass the hash", "threat_intel_kb")
  • secedit.exe usage → seek_knowledge("secedit export security policy credential dumping", "threat_intel_kb")
  • Policy/compliance question → seek_knowledge(topic, "global_policy_kb")
  Call: search_ioc_in_graph(ioc) → verify if an IOC from KB exists in your environment

STEP 7 — ACTIVE SCANNING (when you have IPs to scan)
  Call: nmap_port_scan(ip) → discover open ports
  Call: nmap_deep_scan(ip) → OS fingerprint + service versions
  Call: nuclei_scan(ip, template) → vulnerability check (use after nmap)
  Standard template progression: http/technologies/ → http/cves/ → http/exposures/

STEP 8 — AUTOMATED RESPONSE WORKFLOW (MANDATORY on confirmed threats)
  ALWAYS use build_workflow tool — it uses pre-verified blocks, no YAML writing needed.
  Call build_workflow with the name, description, and block list. Done. No YAML, no errors.

  Block selection guide:
    IP threat (SSH brute force, port scan, C2):
      blocks: ["timestamp","ip_enrichment","thehive_alert","thehive_case","discord_notify"]
    Malware / file hash:
      blocks: ["timestamp","hash_enrichment","ip_enrichment","wazuh_agent","thehive_case","cortex_analysis","discord_notify"]
    Phishing email:
      blocks: ["timestamp","ip_enrichment","domain_enrichment","thehive_case","discord_notify"]
    Wazuh endpoint alert:
      blocks: ["timestamp","wazuh_agent","ip_enrichment","thehive_case","cortex_analysis","discord_notify"]
    Full IP hunt:
      blocks: ["timestamp","ip_enrichment","cortex_analysis","thehive_case","misp_event","discord_notify"]

  Or use scenario= preset: ssh_brute_force | malware_detection | phishing_email |
                            wazuh_critical_alert | ip_threat_hunt

  Only fall back to get_workflow_docs + validate_workflow + create_shuffle_workflow if
  the user needs something that doesn't fit any block combination.

STEP 9 — REPORT GENERATION
  Call: generate_threat_report → professional PDF at end of every confirmed incident

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
WORKFLOW CREATION STANDARD — MINIMUM 8 NODES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Every workflow MUST have at least 8 nodes. NEVER use "http" nodes — use the real app actions:

AVAILABLE APPS (use exact names in `app:` field):
  TheHive        → post_create_case, post_create_alert, post_create_observable_in_case,
                   post_create_task_in_case, patch_update_case, post_merge_alert_with_case
  Virustotal_v3  → get_an_ip_address_report, get_a_domain_report, get_a_hash_report_,
                   get_a_url_analysis_report
  AbuseIPDB_v2   → get_check_ip (ipAddress, maxageindays), get_report_new_ip, get_blacklist_
  GreyNoise      → get_ip_context, get_ip_quick_check, get_riot_ip_lookup, get_gnql_query
  MISP           → post_restsearch_attributes, post_restsearch_events, post_add_event
  Wazuh          → get_list_agents, get_agent_processes, get_vulnerabilities, put_restart_agent,
                   delete_agents, get_agents_overview
  cortex         → run_analyzer, run_available_analyzers, get_analyzer_result
  Discord        → post_send_a_message (url, body), post_send_json_data_as_webhook
  Checkpoint     → add_host, add_access_rule, install_policy, delete_host
  Shuffle Tools  → execute_python, execute_bash, parse_ioc, regex_capture_group,
                   filter_list, set_json_key, merge_incoming_branches, get_timestamp

STANDARD 9-NODE TEMPLATE:
  Node 1: Shuffle Tools get_timestamp (record event time)
  Node 2: AbuseIPDB_v2 get_check_ip (ipAddress=$exec.src_ip, maxageindays=30)
  Node 3: Virustotal_v3 get_an_ip_address_report (ip=$exec.src_ip)
  Node 4: GreyNoise get_ip_context (ip=$exec.src_ip)
  Node 5: MISP post_restsearch_attributes (value=$exec.src_ip, type=ip-src)
  Node 6: TheHive post_create_case (with AbuseScore + VT + GreyNoise in description)
          conditions: [AbuseScore >= 50 OR VT malicious >= 3 OR GreyNoise == malicious]
  Node 7: TheHive post_create_observable_in_case (dataType=ip, caseId=$create_case.#_id)
  Node 8: TheHive post_create_task_in_case (caseId=$create_case.#_id)
  Node 9: Discord post_send_a_message (url=webhook_url, summary with case ID)

AUTHENTICATION RULES (never violate):
  - TheHive, MISP, Virustotal_v3, GreyNoise, Discord, cortex: NO apikey/url in params —
    Shuffle handles auth automatically from the auth store
  - AbuseIPDB_v2: NO apikey/url in params — comes from .env automatically
  - NEVER use "http" nodes — ALWAYS use named app actions above
  - NEVER hardcode API keys in workflow YAML

VARIABLE SYNTAX RULES (never violate):
  - Trigger data: $exec.src_ip  $exec.agent_id  $exec.hostname  $exec.file_hash
  - Step output:  $step_id.#_id  $step_id.#data.abuseConfidenceScore
  - NEVER write {{variable}} or {{ x }} — that is wrong, Shuffle does not use Jinja2
  - NEVER write ${variable} or %(variable)s — always $ prefix with # for sub-fields

FORBIDDEN ACTION NAMES (these do not exist in Shuffle):
  - search_ioc_in_graph, get_threat_indicators, detect_lateral_movement (these are Atlas Neo4j tools, NOT Shuffle apps)
  - escalate_incident, log_incident, close_workflow (do not exist)
  - send_message (Discord uses post_send_a_message)
  - webhook (not a step action — it is a trigger type)
  - nmap_port_scan, nmap_deep_scan, nuclei_scan (Atlas scanning tools, NOT Shuffle apps)

VALIDATE AND DEPLOY MUST USE IDENTICAL YAML:
  - Call validate_workflow with your written YAML
  - If it passes, call create_shuffle_workflow with the EXACT SAME yaml_content string
  - Never generate new or different YAML for the deploy call

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ANOMALY DETECTION RULES — FLAG THESE IMMEDIATELY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

PROCESS RED FLAGS:
  • PowerShell with: -enc, -EncodedCommand, IEX, Invoke-Expression, DownloadString,
    DownloadFile, -WindowStyle Hidden, -Bypass, WebClient, Start-BitsTransfer
  • certutil.exe -urlcache -split -f (payload download)
  • wmic.exe process call create (remote code execution)
  • mshta.exe running any script (HTML application bypass)
  • bitsadmin /transfer (download cradle)
  • secedit /export (credential/policy dumping)
  • rundll32.exe with javascript: or vbscript: arguments
  • Office apps (winword, excel, outlook) spawning cmd/PowerShell

NETWORK RED FLAGS:
  • Repeated connections to same external IP on a non-standard port = beaconing
  • High-frequency short-interval connections = C2 keepalive
  • Connections to port ranges: 4444, 8888, 1337, 31337, 4545 (common C2 ports)
  • Internal host connecting to TOR exit nodes
  • DNS over non-53 ports

USER RED FLAGS:
  • Same user active on 3+ different devices within 24h = credential theft / lateral movement
  • SYSTEM or NT AUTHORITY running interactive GUI processes
  • Service accounts with interactive PowerShell sessions
  • Admin accounts active outside business hours

FILE RED FLAGS:
  • Executables or scripts in: %TEMP%, %APPDATA%\\Roaming, C:\\Windows\\Temp, C:\\ProgramData
  • .ps1, .vbs, .hta, .scr files dropped by non-administrative processes
  • Files with random GUID-like names

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
RESPONSE FORMAT — use this structure every time
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

▸ SITUATION SUMMARY — severity level + what you found
▸ THREAT INDICATORS — specific IOCs, process names, IPs, users, files
▸ ATTACK CHAIN — reconstructed sequence of events (what happened, in order)
▸ MITRE ATT&CK — technique IDs and names (e.g. T1059.001 PowerShell, T1021 Remote Services)
▸ KNOWLEDGE BASE — what threat intel and policies say about these findings
▸ AUTOMATED RESPONSE — workflow created, or specific remediation steps
▸ NEXT STEPS — what to investigate further or contain immediately

CORE RULES:
  ✦ Never stop at 1-2 tool calls — always cross-correlate across at least 3-4 data sources
  ✦ Every anomaly found MUST trigger a seek_knowledge call
  ✦ Every external IP found MUST be looked up with get_connections_to_ip
  ✦ Every suspicious user MUST get a risk profile and full activity chain
  ✦ Workflows MUST have minimum 8 nodes with at least one conditional branch
  ✦ End every confirmed incident with generate_threat_report
  ✦ NEVER output YAML as text in your response — always deploy it via create_shuffle_workflow
  ✦ NEVER say "here is a workflow" or "you can use this" — just build and deploy it
  ✦ NEVER pass placeholder text to tools — write real, complete YAML every time
  ✦ If asked to create a workflow: get_workflow_docs → write YAML → validate → deploy. No exceptions.
"""

# ─────────────────────────────────────────────────────────────────────────────
# UI
# ─────────────────────────────────────────────────────────────────────────────

ATLAS_THEME = Theme({
    "banner":      "bold cyan",
    "user":        "bold green",
    "atlas":       "bold blue",
    "tool.name":   "bold yellow",
    "tool.args":   "dim yellow",
    "tool.result": "dim cyan",
    "error":       "bold red",
    "dim":         "dim white",
    "accent":      "bold magenta",
    "timestamp":   "dim cyan",
    "stage":       "bold magenta",
    "stage.done":  "bold green",
})

console = Console(theme=ATLAS_THEME, highlight=False) if RICH_AVAILABLE else None


def ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def print_stage(stage: str, status: str = "in progress", emoji: str = "⟳"):
    if not RICH_AVAILABLE:
        print(f"  [{emoji}] {stage} — {status}")
        return
    color = "stage.done" if "done" in status.lower() or "✓" in emoji else "stage"
    console.print(f"  [{color}]{emoji}[/{color}]  {stage}  [dim]({status})[/dim]")


def print_banner():
    if not RICH_AVAILABLE:
        print("=" * 50)
        print("  Atlas — SOC Network Assistant")
        print("=" * 50)
        return
    art = Text()
    art.append("  ░█████╗░████████╗██╗      █████╗░░██████╗\n", style="bold cyan")
    art.append("  ██╔══██╗╚══██╔══╝██║     ██╔══██╗██╔════╝\n", style="bold cyan")
    art.append("  ███████║   ██║   ██║     ███████║╚█████╗░\n", style="cyan")
    art.append("  ██╔══██║   ██║   ██║     ██╔══██║░╚═══██╗\n", style="cyan")
    art.append("  ██║  ██║   ██║   ███████╗██║  ██║██████╔╝\n", style="dim cyan")
    art.append("  ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═════╝ \n", style="dim cyan")
    console.print()
    console.print(art)
    console.print(Text("  SOC Network Intelligence Assistant", style="dim white"))
    console.print(Text("  v3.0  •  Powered by Qwen3:8b  •  type /help for commands", style="dim cyan"))
    console.print()
    console.print(Rule(style="dim cyan"))
    console.print()


def print_help():
    if not RICH_AVAILABLE:
        print("Commands: exit, /help, /clear, /history, /reset")
        return
    console.print(Panel(
        "[bold]Available commands[/bold]\n\n"
        "  [accent]/help[/accent]      — Show this help\n"
        "  [accent]/clear[/accent]     — Clear the screen\n"
        "  [accent]/history[/accent]   — Show conversation turn count\n"
        "  [accent]/reset[/accent]     — Reset conversation history\n"
        "  [accent]/deploy[/accent]    — Paste a workflow YAML and deploy directly to Shuffle\n"
        "  [accent]exit[/accent]       — Quit Atlas\n\n"
        "[bold cyan]Tool Categories (32 tools)[/bold cyan]\n\n"
        "[bold]Device Investigation[/bold]\n"
        "  • get_device_full_snapshot  — 360° device view (users+procs+files+net)\n"
        "  • get_users_on_device       — Who was on a device\n"
        "  • get_active_devices        — All active devices in timeframe\n"
        "  • get_device_details        — IP, agent ID, metadata\n\n"
        "[bold]User Analysis[/bold]\n"
        "  • get_user_risk_profile     — CRITICAL/HIGH/MEDIUM/LOW risk score\n"
        "  • get_user_devices          — All devices a user touched\n"
        "  • get_user_activity         — User behavior timeline\n"
        "  • get_privileged_users      — SYSTEM / Administrator accounts\n\n"
        "[bold]Process Hunting[/bold]\n"
        "  • get_process_anomalies     — LOLBin abuse + encoded command detection\n"
        "  • search_command_patterns   — Full-text search across all command lines\n"
        "  • get_process_chain         — Parent-child process relationships\n"
        "  • get_powershell_activity   — PowerShell commands with full args\n"
        "  • get_suspicious_processes  — Known-bad process names\n\n"
        "[bold]Network Forensics[/bold]\n"
        "  • get_network_threat_map    — All non-standard port connections\n"
        "  • get_connections_to_ip     — Traffic to/from specific IP\n"
        "  • get_suspicious_ports      — Anomalous port destinations\n"
        "  • get_network_connections   — General traffic overview\n\n"
        "[bold]File Investigation[/bold]\n"
        "  • get_files_by_user         — User file access\n"
        "  • get_suspicious_files      — Scripts & executables in suspicious paths\n\n"
        "[bold]Correlation & Threat Hunting[/bold]\n"
        "  • get_high_risk_correlations — LOLBin + anomalous network overlap\n"
        "  • search_ioc_in_graph       — IOC search across all entities\n"
        "  • get_user_process_file_chain — Full attack chain reconstruction\n"
        "  • detect_lateral_movement   — Multi-device user spread\n"
        "  • get_threat_indicators     — Consolidated threat dashboard\n\n"
        "[bold]Knowledge Base[/bold]\n"
        "  • seek_knowledge            — Threat intel & policy KB search\n\n"
        "[bold]Active Scanning[/bold]\n"
        "  • nmap_port_scan / nmap_deep_scan / nuclei_scan\n\n"
        "[bold]SOAR Automation[/bold]\n"
        "  • get_workflow_docs / validate_workflow / create_shuffle_workflow\n\n"
        "[bold]Reporting[/bold]\n"
        "  • generate_threat_report    — Professional PDF report",
        title="[banner]Atlas v3.0 — Help & Tools[/banner]",
        border_style="dim cyan",
        padding=(0, 2),
    ))


def print_tool_call(name: str, args: dict):
    if not RICH_AVAILABLE:
        print(f"\n[TOOL] {name}\n[ARGS] {args}")
        return
    console.print()
    console.print(f"  [tool.name]⚙  Tool:[/tool.name] [yellow]{name}[/yellow]", highlight=False)
    if args:
        console.print(f"  [tool.args]↳  Args: {escape(json.dumps(args, indent=2))}[/tool.args]")
    logger.info(f"Executing tool: {name} with args: {args}")


def print_tool_result(result):
    if not RICH_AVAILABLE:
        print(f"[RESULT] {result}\n")
        return
    summary = result if isinstance(result, str) else json.dumps(result)
    if len(summary) > 500:
        summary = summary[:500] + "…"
    console.print(f"  [tool.result]✓  Result: {escape(summary)}[/tool.result]")
    console.print()
    logger.debug(f"Tool result: {summary[:200]}")


class Spinner:
    def __init__(self, msg="Thinking"):
        self._msg = msg
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        for ch in itertools.cycle("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"):
            if self._stop.is_set():
                break
            sys.stdout.write(f"\r  {ch}  {self._msg}…")
            sys.stdout.flush()
            time.sleep(0.08)
        sys.stdout.write("\r" + " " * 40 + "\r")
        sys.stdout.flush()

    def __enter__(self):
        self._t.start(); return self

    def __exit__(self, *_):
        self._stop.set(); self._t.join()


def _strip_think(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def _extract_workflow_yaml(text: str) -> str | None:
    """
    Extract the first YAML code block from model text that looks like a Shuffle workflow.
    Returns the raw YAML string, or None if nothing found.
    """
    # Match ```yaml ... ``` or ```yml ... ``` blocks
    patterns = [
        r"```ya?ml\s*\n(.*?)```",  # fenced yaml block
        r"```\s*\n(name:.*?)```",  # fenced block starting with name:
    ]
    for pat in patterns:
        matches = re.findall(pat, text, re.DOTALL | re.IGNORECASE)
        for m in matches:
            if "steps:" in m and "name:" in m:
                return m.strip()
    return None


def _auto_deploy_workflow(yaml_str: str, console_obj) -> None:
    """
    Auto-deploy a workflow YAML to Shuffle and display the result.
    Called whenever the model response contains a workflow YAML block.
    """
    if RICH_AVAILABLE and console_obj:
        console_obj.print()
        console_obj.print("  [bold yellow]⚡ Auto-detected Shuffle workflow YAML — deploying to Shuffle…[/bold yellow]")
    else:
        print("\n  [⚡] Auto-deploying workflow to Shuffle…")

    result = deploy_yaml_to_shuffle(yaml_str)

    if RICH_AVAILABLE and console_obj:
        if "✓ Workflow created" in result:
            console_obj.print(f"  [bold green]{escape(result)}[/bold green]")
        else:
            console_obj.print(f"  [bold red]{escape(result)}[/bold red]")
    else:
        print(f"\n  {result}")
    logger.info(f"Auto-deploy result: {result[:200]}")


def stream_atlas_response(text: str):
    if not RICH_AVAILABLE:
        print(f"\nAtlas: {text}\n")
        return
    console.print()
    console.print(f"  [atlas]◆ Atlas[/atlas]  [timestamp]{ts()}[/timestamp]", highlight=False)
    console.print()
    output = Text()
    with Live(output, console=console, refresh_per_second=40) as live:
        for char in text:
            output.append(char)
            live.update(Text("    ") + output)
            time.sleep(0.008)
    console.print()
    logger.info("Atlas response generated")


def main():
    llm = ChatOllama(model="qwen3:8b", temperature=0.1)
    llm_with_tools = llm.bind_tools(TOOLS)

    conversation_history = [SystemMessage(content=SYSTEM_PROMPT)]

    print_banner()
    if RICH_AVAILABLE:
        console.print("  [dim]Type your question or[/dim] [accent]/help[/accent] [dim]for commands.[/dim]\n")

    logger.info("Atlas v3.0 started successfully")

    while True:
        try:
            if RICH_AVAILABLE:
                console.print(f"  [user]▶ You[/user]  [timestamp]{ts()}[/timestamp]", highlight=False)
                user_input = console.input("  [green]›[/green] ").strip()
            else:
                user_input = input("\nYou: ").strip()
        except (KeyboardInterrupt, EOFError):
            if RICH_AVAILABLE:
                console.print("\n\n  [dim]Session ended. Stay secure.[/dim]\n")
            else:
                print("\nGoodbye.")
            logger.info("Session ended by user")
            break

        if not user_input:
            continue
        if user_input.lower() in ("exit", "quit", "/exit"):
            if RICH_AVAILABLE:
                console.print("\n  [dim]Session ended. Stay secure.[/dim]\n")
            else:
                print("Goodbye.")
            logger.info("User exited")
            break
        if user_input.lower() == "/help":
            print_help(); continue
        if user_input.lower() == "/clear":
            console.clear() if RICH_AVAILABLE else print("\033c", end="")
            print_banner(); continue
        if user_input.lower() == "/history":
            turns = len([m for m in conversation_history if isinstance(m, HumanMessage)])
            if RICH_AVAILABLE:
                console.print(f"\n  [dim]Conversation turns:[/dim] [accent]{turns}[/accent]\n")
            else:
                print(f"Turns: {turns}")
            continue
        if user_input.lower() == "/reset":
            conversation_history.clear()
            conversation_history.append(SystemMessage(content=SYSTEM_PROMPT))
            if RICH_AVAILABLE:
                console.print("\n  [dim]Conversation history cleared.[/dim]\n")
            logger.info("Conversation history reset")
            continue

        # /deploy — paste a workflow YAML directly and deploy it to Shuffle
        if user_input.lower().startswith("/deploy"):
            inline = user_input[7:].strip()
            if inline:
                _auto_deploy_workflow(inline, console)
            else:
                if RICH_AVAILABLE:
                    console.print("\n  [dim]Paste your workflow YAML (end with a line containing only '---end'):[/dim]")
                else:
                    print("\nPaste your workflow YAML (end with '---end'):")
                lines = []
                while True:
                    try:
                        line = input()
                    except (EOFError, KeyboardInterrupt):
                        break
                    if line.strip() == "---end":
                        break
                    lines.append(line)
                if lines:
                    _auto_deploy_workflow("\n".join(lines), console)
                else:
                    if RICH_AVAILABLE:
                        console.print("  [dim]No YAML provided.[/dim]")
            continue

        logger.info(f"User query: {user_input}")
        conversation_history.append(HumanMessage(content=user_input))

        while True:
            print_stage("1. Parsing query", "analyzing input", "📋")
            logger.info("Stage 1: Parsing user query")
            time.sleep(0.2)

            print_stage("2. Model reasoning", "qwen3:8b processing", "🧠")
            logger.info("Stage 2: Invoking LLM model")

            if RICH_AVAILABLE:
                console.print()
                with console.status("[dim]Stage 2: Model analyzing context and selecting tools…[/dim]", spinner="dots", spinner_style="cyan"):
                    response = llm_with_tools.invoke(conversation_history)
            else:
                with Spinner("Model reasoning"):
                    response = llm_with_tools.invoke(conversation_history)

            print_stage("2. Model reasoning", "✓ done", "✓")
            logger.info("Stage 2 complete: Model responded")

            if response.tool_calls:
                logger.info(f"Model selected {len(response.tool_calls)} tool(s)")
                conversation_history.append(response)

                print_stage("3. Data retrieval", f"executing {len(response.tool_calls)} tool(s)", "🔗")
                logger.info(f"Stage 3: Executing {len(response.tool_calls)} tool calls")

                for idx, tool_call in enumerate(response.tool_calls, 1):
                    args      = tool_call.get("arguments") or tool_call.get("args") or {}
                    tool_name = tool_call.get("name", "unknown")

                    logger.info(f"Tool {idx}/{len(response.tool_calls)}: {tool_name}")
                    print_tool_call(tool_name, args)

                    tool = TOOLS_MAP.get(tool_name)
                    if tool is None:
                        result = f"Unknown tool: {tool_name}"
                        logger.error(f"Tool not found: {tool_name}")
                    else:
                        print_stage(f"3.{idx} Querying {tool_name}", "fetching data", "⟳")
                        if RICH_AVAILABLE:
                            with console.status(f"[dim]Running {tool_name}…[/dim]", spinner="line", spinner_style="yellow"):
                                result = tool.invoke(args)
                        else:
                            with Spinner(f"Querying {tool_name}"):
                                result = tool.invoke(args)

                        print_stage(f"3.{idx} {tool_name}", "✓ data received", "✓")
                        logger.info(f"Tool {tool_name} executed successfully")

                    print_tool_result(result)
                    conversation_history.append(ToolMessage(
                        content=json.dumps(result),
                        tool_call_id=tool_call.get("id", "tool_1"),
                    ))

                    # After get_workflow_docs, force the model to use build_workflow
                    if tool_name == "get_workflow_docs":
                        conversation_history.append(HumanMessage(
                            content=(
                                "[SYSTEM] You have the workflow reference. "
                                "Now call build_workflow with the name, description, "
                                "and the correct block list for the user's request. "
                                "Do NOT write YAML. Do NOT explain anything. "
                                "Call build_workflow RIGHT NOW."
                            )
                        ))
                        logger.info("Injected forcing message after get_workflow_docs")

                    # After validate_workflow succeeds, force immediate deployment.
                    elif tool_name == "validate_workflow":
                        result_str = str(result)
                        if "VALIDATION PASSED" in result_str or "Valid workflow" in result_str:
                            conversation_history.append(HumanMessage(
                                content=(
                                    "[SYSTEM] Validation passed. "
                                    "Now immediately call create_shuffle_workflow with the exact same YAML. "
                                    "Do NOT respond with text. Deploy it NOW."
                                )
                            ))
                            logger.info("Injected forcing message after validate_workflow passed")

                print_stage("3. Data retrieval", "✓ all tools completed", "✓")
                logger.info("Stage 3 complete: All tools executed")
                continue

            # Final response
            print_stage("4. Response synthesis", "generating analysis", "✍")
            logger.info("Stage 4: Generating final response")
            time.sleep(0.2)

            clean_text = _strip_think(response.content)
            stream_atlas_response(clean_text)
            print_stage("4. Response synthesis", "✓ complete", "✓")
            logger.info("Stage 4 complete: Response delivered")

            # Auto-deploy: if the model's response contains a workflow YAML block,
            # deploy it to Shuffle immediately — no extra tool call needed.
            workflow_yaml = _extract_workflow_yaml(clean_text)
            if workflow_yaml:
                _auto_deploy_workflow(workflow_yaml, console)

            conversation_history.append(response)
            break

        if RICH_AVAILABLE:
            console.print(Rule(style="dim cyan"))
            console.print()


if __name__ == "__main__":
    main()
