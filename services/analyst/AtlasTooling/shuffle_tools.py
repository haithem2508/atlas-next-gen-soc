"""
shuffle_tools.py — LangChain tools for Shuffle SOAR workflow automation.

Exposes three tools an AI agent can call:

  1. get_workflow_docs     → Returns the full YAML format reference so the agent
                             knows what apps, actions, and params are available.

  2. validate_workflow     → Compiles a YAML string without deploying it.
                             Returns a success summary or a detailed error message.

  3. create_shuffle_workflow → Deploys a YAML string to Shuffle.
                               Returns the workflow ID and webhook URL (if applicable).

YAML AUTHENCATION NOTES (important for the agent)
--------------------------------------------------
- TheHive, MISP, VirusTotal (Virustotal_v3), Discord, Active Directory, Cortex:
  authentication_id is selected automatically from Shuffle's configured auth list.
  Do NOT include apikey or url params for these apps — Shuffle handles it.
  Optionally add `auth: "label substring"` to a step to pick a specific auth entry.

- AbuseIPDB (AbuseIPDB_v2):
  API key is read from the .env file (ABUSEIPDB_API_KEY). Do not hardcode it.

- HTTP and Shuffle Tools:
  No global credentials. Specify per-call headers/params as needed.

USAGE WITH OLLAMA
-----------------
    from langchain_ollama import ChatOllama
    from langchain.agents import create_tool_calling_agent, AgentExecutor
    from langchain_core.prompts import ChatPromptTemplate
    from shuffle_tools import get_shuffle_tools

    llm = ChatOllama(model="llama3.1:8b", temperature=0)
    tools = get_shuffle_tools()
    prompt = ChatPromptTemplate.from_messages([
        ("system", SYSTEM_PROMPT),  # see get_system_prompt() below
        ("human", "{input}"),
        ("placeholder", "{agent_scratchpad}"),
    ])
    agent = create_tool_calling_agent(llm, tools, prompt)
    executor = AgentExecutor(agent=agent, tools=tools, verbose=True)
    result = executor.invoke({"input": "Create an SSH brute force response workflow"})
"""

import os
import io
import yaml
from pathlib import Path
from typing import Optional
from pydantic import BaseModel, Field
from langchain_core.tools import StructuredTool

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent / ".env", override=False)
except ImportError:
    pass

from AtlasTooling.shuffle_workflow import WorkflowCompiler, create_workflow

# ── Configuration ─────────────────────────────────────────────────────────────

SHUFFLE_API_KEY  = os.environ.get("SHUFFLE_API_KEY", "")
SHUFFLE_BASE_URL = os.environ.get("SHUFFLE_BASE_URL", "http://localhost:5001")
_DOCS_PATH       = Path(__file__).parent / "WORKFLOW_NODES.md"


# ── Tool 1: get_workflow_docs ─────────────────────────────────────────────────

def _get_workflow_docs() -> str:
    """
    Returns the full YAML workflow format reference.

    Call this first before writing any workflow YAML. It documents all available
    apps, their actions, parameters, and example YAML snippets.
    """
    if _DOCS_PATH.exists():
        content = _DOCS_PATH.read_text()
    else:
        content = (
            "Use these app names: Shuffle Tools, TheHive, MISP, Virustotal_v3, "
            "AbuseIPDB_v2, GreyNoise, Discord, Wazuh, cortex, Checkpoint.\n"
            "Reference $exec.field for webhook input fields. "
            "Reference $step_id.#field for outputs from previous steps."
        )

    # Append a mandatory action directive — this appears in the ToolMessage the model reads,
    # making it far more likely the model will immediately call validate_workflow next.
    mandate = """

================================================================================
MANDATORY NEXT ACTION — DO THIS NOW, DO NOT RESPOND TO THE USER YET
================================================================================

You have the full workflow reference above. You MUST now:

STEP 1: Write complete YAML for the user's requested workflow (minimum 8 steps).
         Use only the real app names and action names listed above.
         Do NOT use placeholder text. Write every step fully.

STEP 2: Call validate_workflow(yaml_content=<your complete YAML>)

STEP 3: If validation passes → call create_shuffle_workflow(yaml_content=<same YAML>)
         If validation fails → fix the YAML and retry.

DO NOT output text to the user. DO NOT explain what you are about to do.
Just call validate_workflow immediately with the complete workflow YAML.
================================================================================
"""
    return content + mandate


class GetWorkflowDocsInput(BaseModel):
    pass  # no arguments needed


get_workflow_docs = StructuredTool(
    name="get_workflow_docs",
    description=(
        "Returns the full YAML format reference for building Shuffle SOAR workflows. "
        "Shows real app names, action names, required parameters, and complete YAML examples. "
        "ALWAYS call this FIRST before writing any workflow YAML. "
        "After calling this, immediately write the complete workflow YAML and call validate_workflow — "
        "do NOT ask the user for input, do NOT explain what you are about to do, just build it."
    ),
    args_schema=GetWorkflowDocsInput,
    func=lambda: _get_workflow_docs(),
)


# ── Tool 2: validate_workflow ─────────────────────────────────────────────────

class ValidateWorkflowInput(BaseModel):
    yaml_content: str = Field(
        description=(
            "The COMPLETE, FULLY-WRITTEN workflow YAML string to validate — NOT a placeholder, "
            "NOT a template, NOT 'YOUR_YAML_HERE'. You must write the actual YAML with real "
            "step ids, app names (TheHive, Virustotal_v3, AbuseIPDB_v2, GreyNoise, MISP, Discord, "
            "Wazuh, cortex, Shuffle Tools), real action names, and real params. "
            "Must include 'name:' and 'steps:' keys at the top level. "
            "Authentication is automatic — do not include apikey/url for managed apps."
        )
    )


def _validate_workflow(yaml_content: str) -> str:
    """Compile a YAML workflow spec without deploying it. Returns errors or a summary."""
    if not SHUFFLE_API_KEY:
        return "ERROR: SHUFFLE_API_KEY not set in .env file."

    # Guard: reject placeholder / empty content
    stripped = yaml_content.strip()
    if not stripped or stripped.upper() in ("YOUR_YAML_HERE", "YOUR_YAML_CONTENT_HERE", "YAML_HERE"):
        return (
            "ERROR: yaml_content is a placeholder, not a real workflow.\n"
            "You must provide the actual YAML workflow text with 'name:' and 'steps:' keys.\n"
            "Call get_workflow_docs first, then build the YAML using the real app actions shown there."
        )

    try:
        spec = yaml.safe_load(yaml_content)
    except yaml.YAMLError as e:
        return f"YAML PARSE ERROR: {e}"

    if not isinstance(spec, dict):
        return (
            f"YAML STRUCTURE ERROR: Expected a mapping with 'name:' and 'steps:' keys, "
            f"but got {type(spec).__name__}.\n"
            "Ensure your YAML starts at column 0 with:\n"
            "  name: \"My Workflow\"\n"
            "  steps:\n"
            "    - id: first_step\n"
            "      ..."
        )

    try:
        compiler = WorkflowCompiler(api_key=SHUFFLE_API_KEY, base_url=SHUFFLE_BASE_URL)
        payload = compiler.compile(spec)
    except Exception as e:
        return f"COMPILE ERROR: {e}"

    actions = payload.get("actions", [])
    branches = payload.get("branches", [])
    triggers = payload.get("triggers", [])

    lines = [f"✓ Valid workflow: '{payload['name']}'"]
    lines.append(f"  Actions  : {len(actions)} nodes")
    lines.append(f"  Branches : {len(branches)} edges")
    if triggers:
        lines.append(f"  Trigger  : {triggers[0].get('trigger_type')} ({triggers[0].get('label')})")

    auth_missing = []
    for a in actions:
        if not a.get("authentication_id") and a.get("app_name") not in ("Shuffle Tools", "http"):
            auth_missing.append(a["label"])
    if auth_missing:
        lines.append(f"  ⚠ No Shuffle auth found for nodes: {auth_missing}")
        lines.append("    → These will use params from .env or explicit YAML values.")

    lines.append("")
    lines.append("✅ VALIDATION PASSED — NOW YOU MUST call create_shuffle_workflow with the same YAML to deploy it to Shuffle.")
    return "\n".join(lines)


validate_workflow = StructuredTool(
    name="validate_workflow",
    description=(
        "Validates a COMPLETE workflow YAML string by compiling it without deploying. "
        "Catches YAML syntax errors, unknown app names, and missing auth. "
        "Call with your fully-written YAML (not a placeholder). "
        "On success: immediately call create_shuffle_workflow with the same YAML. "
        "On error: fix the YAML and retry validate_workflow. "
        "Do NOT report the validation result to the user — just proceed to deploy."
    ),
    args_schema=ValidateWorkflowInput,
    func=lambda yaml_content: _validate_workflow(yaml_content),
)


# ── Tool 3: create_shuffle_workflow ──────────────────────────────────────────

class CreateWorkflowInput(BaseModel):
    yaml_content: str = Field(
        description=(
            "The COMPLETE, FULLY-WRITTEN workflow YAML string to deploy to Shuffle — NOT a placeholder. "
            "Write every step with real ids, app names, action names, and params. "
            "Must include 'name:' and 'steps:' at the top level. Minimum 8 steps. "
            "Do NOT hardcode API keys — authentication is automatic for TheHive, MISP, "
            "Virustotal_v3, GreyNoise, Discord, cortex. "
            "For AbuseIPDB_v2, credentials are read from .env automatically. "
            "Include 'trigger: {type: webhook, label: my-label}' to add a webhook trigger."
        )
    )


def _create_shuffle_workflow(yaml_content: str) -> str:
    """Deploy a workflow YAML to Shuffle. Returns workflow ID and webhook URL."""
    if not SHUFFLE_API_KEY:
        return "ERROR: SHUFFLE_API_KEY not set in .env file."

    # Guard: reject placeholder / empty content
    stripped = yaml_content.strip()
    if not stripped or stripped.upper() in ("YOUR_YAML_HERE", "YOUR_YAML_CONTENT_HERE", "YAML_HERE"):
        return (
            "ERROR: yaml_content is a placeholder, not a real workflow.\n"
            "You must provide the actual YAML workflow text with 'name:' and 'steps:' keys.\n"
            "Call get_workflow_docs first, then build the YAML using the real app actions shown there."
        )

    try:
        spec = yaml.safe_load(yaml_content)
    except yaml.YAMLError as e:
        return f"YAML PARSE ERROR: {e}"

    if not isinstance(spec, dict):
        return (
            f"YAML STRUCTURE ERROR: Expected a mapping with 'name:' and 'steps:' keys, "
            f"but got {type(spec).__name__}.\n"
            "Ensure your YAML starts at column 0 with:\n"
            "  name: \"My Workflow\"\n"
            "  steps:\n"
            "    - id: first_step\n"
            "      ..."
        )

    try:
        compiler = WorkflowCompiler(api_key=SHUFFLE_API_KEY, base_url=SHUFFLE_BASE_URL)
        result = compiler.deploy(spec)
    except Exception as e:
        return f"DEPLOY ERROR: {e}"

    wf_id   = result.get("id", "unknown")
    wf_name = result.get("name", spec.get("name", "?"))
    lines   = [f"✓ Workflow created: '{wf_name}'", f"  ID: {wf_id}"]

    # Extract webhook URL if present
    for t in result.get("triggers", []):
        if t.get("trigger_type") == "WEBHOOK":
            for p in t.get("parameters", []):
                if p.get("name") == "url" and p.get("value"):
                    lines.append(f"  Webhook URL: {p['value']}")
            if not any(p.get("name") == "url" and p.get("value") for p in t.get("parameters", [])):
                lines.append(
                    f"  Webhook URL: open Shuffle UI → workflow → webhook node to copy URL"
                )
            lines.append(f"  Trigger label: {t.get('label')}")

    lines.append(f"  View: {SHUFFLE_BASE_URL}/workflows/{wf_id}")
    return "\n".join(lines)


create_shuffle_workflow = StructuredTool(
    name="create_shuffle_workflow",
    description=(
        "Deploys a complete workflow YAML string to the Shuffle SOAR platform. "
        "Returns the workflow ID and webhook URL. "
        "Call validate_workflow first to check for errors."
    ),
    args_schema=CreateWorkflowInput,
    func=lambda yaml_content: _create_shuffle_workflow(yaml_content),
)


# ── Tool 4: build_workflow ────────────────────────────────────────────────────
# Assembles pre-verified building blocks into a deployed Shuffle workflow.
# The model NEVER writes YAML — it just picks block names.

from AtlasTooling.workflow_blocks import (
    BLOCK_CATALOG, SCENARIO_PRESETS, list_blocks,
    block_timestamp, block_ip_enrichment, block_hash_enrichment,
    block_domain_enrichment, block_url_enrichment, block_wazuh_agent,
    block_thehive_alert, block_thehive_case, block_cortex_analysis,
    block_discord_notify, block_misp_event, block_checkpoint_block,
)


class BuildWorkflowInput(BaseModel):
    name: str = Field(
        description=(
            "Exact name for the workflow as it will appear in Shuffle (e.g. 'sshbruteforceV3')."
        )
    )
    description: str = Field(
        description="One sentence describing what this workflow does."
    )
    blocks: list = Field(
        description=(
            "Ordered list of block names to include. Each block is a pre-verified group of nodes. "
            "Available blocks: timestamp, ip_enrichment, hash_enrichment, domain_enrichment, "
            "url_enrichment, wazuh_agent, thehive_alert, thehive_case, cortex_analysis, "
            "discord_notify, misp_event, checkpoint_block. "
            "For SSH brute force: ['timestamp','ip_enrichment','thehive_alert','thehive_case','discord_notify']. "
            "For malware: ['timestamp','hash_enrichment','ip_enrichment','wazuh_agent','thehive_case','cortex_analysis','discord_notify']. "
            "For phishing: ['timestamp','ip_enrichment','domain_enrichment','thehive_case','discord_notify']."
        )
    )
    trigger_label: str = Field(
        default="atlas-webhook",
        description="Label for the webhook trigger node (e.g. 'ssh-brute-force-webhook')."
    )
    scenario: str = Field(
        default="",
        description=(
            "Optional: use a preset scenario to auto-fill blocks and trigger fields. "
            "Presets: ssh_brute_force, malware_detection, phishing_email, "
            "wazuh_critical_alert, ip_threat_hunt."
        )
    )
    discord_webhook_url: str = Field(
        default="https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/TOKEN",
        description="Discord webhook URL for the discord_notify block."
    )


def _build_workflow(
    name: str,
    description: str,
    blocks: list,
    trigger_label: str = "atlas-webhook",
    scenario: str = "",
    discord_webhook_url: str = "https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/TOKEN",
) -> str:
    """Assemble pre-verified building blocks into a Shuffle workflow and deploy it."""
    if not SHUFFLE_API_KEY:
        return "ERROR: SHUFFLE_API_KEY not set in .env file."

    # Use preset if given and blocks is empty
    if scenario and scenario in SCENARIO_PRESETS and not blocks:
        preset = SCENARIO_PRESETS[scenario]
        blocks = preset["blocks"]
        if not description:
            description = preset["description"]
        if not trigger_label or trigger_label == "atlas-webhook":
            trigger_label = scenario.replace("_", "-") + "-webhook"

    if not blocks:
        return (
            "ERROR: No blocks specified. "
            f"Available: {', '.join(BLOCK_CATALOG.keys())}. "
            f"Presets: {', '.join(SCENARIO_PRESETS.keys())}."
        )

    # Validate block names
    unknown = [b for b in blocks if b not in BLOCK_CATALOG]
    if unknown:
        return (
            f"ERROR: Unknown blocks: {unknown}. "
            f"Available: {', '.join(BLOCK_CATALOG.keys())}."
        )

    # ── Determine context from selected blocks ────────────────────────────────
    has_ip_enrichment   = "ip_enrichment"   in blocks
    has_hash_enrichment = "hash_enrichment" in blocks
    has_wazuh           = "wazuh_agent"     in blocks
    has_case            = "thehive_case"    in blocks

    # ── Build description strings with real variable references ───────────────
    enrichment_parts = []
    if has_ip_enrichment:
        enrichment_parts += [
            "AbuseIPDB Score: $check_abuseipdb.#data.abuseConfidenceScore/100",
            "VT Malicious: $check_vt_ip.#data.attributes.last_analysis_stats.malicious/90",
            "GreyNoise: $check_greynoise.#classification",
        ]
    if has_hash_enrichment:
        enrichment_parts += [
            "VT Hash Malicious: $check_vt_hash.#data.attributes.last_analysis_stats.malicious/90",
        ]
    if has_wazuh:
        enrichment_parts += ["Wazuh Agent: $exec.agent_id"]

    enrichment_str = " | ".join(enrichment_parts) if enrichment_parts else "See trigger payload"

    # Observable type and value
    if has_ip_enrichment:
        obs_type = "ip"
        obs_value = "$exec.src_ip"
        obs_msg = f"Source IP — {enrichment_str}"
    elif has_hash_enrichment:
        obs_type = "hash"
        obs_value = "$exec.file_hash"
        obs_msg = f"Suspicious file hash — {enrichment_str}"
    else:
        obs_type = "ip"
        obs_value = "$exec.src_ip"
        obs_msg = "IOC from trigger"

    # Task description
    task_title = f"Investigate: {name}"
    task_desc = (
        f"1. Review enrichment data for trigger IOCs\\n"
        f"2. Confirm whether IOC is malicious\\n"
        f"3. Identify affected hosts and users\\n"
        f"4. Apply containment (block IP at firewall, isolate host)\\n"
        f"5. Update case with findings\\n"
        f"6. Escalate to Tier 2 if confirmed"
    )

    # Discord message
    discord_msg_parts = [f"**{name.upper()} ALERT**"]
    if "src_ip" in trigger_label or has_ip_enrichment:
        discord_msg_parts.append("Src: $exec.src_ip")
    if "hostname" in description.lower() or "host" in description.lower():
        discord_msg_parts.append("Host: $exec.dst_hostname")
    if has_ip_enrichment:
        discord_msg_parts.append("AbuseScore: $check_abuseipdb.#data.abuseConfidenceScore")
        discord_msg_parts.append("VT: $check_vt_ip.#data.attributes.last_analysis_stats.malicious/90")
        discord_msg_parts.append("GreyNoise: $check_greynoise.#classification")
    if has_case:
        discord_msg_parts.append("Case: $create_case.#_id")
    discord_msg = " | ".join(discord_msg_parts)

    # ── Assemble steps from blocks ─────────────────────────────────────────────
    all_steps = []
    for block_name in blocks:
        if block_name == "timestamp":
            all_steps.extend(block_timestamp())

        elif block_name == "ip_enrichment":
            all_steps.extend(block_ip_enrichment())

        elif block_name == "hash_enrichment":
            all_steps.extend(block_hash_enrichment())

        elif block_name == "domain_enrichment":
            all_steps.extend(block_domain_enrichment())

        elif block_name == "url_enrichment":
            all_steps.extend(block_url_enrichment())

        elif block_name == "wazuh_agent":
            all_steps.extend(block_wazuh_agent())

        elif block_name == "thehive_alert":
            case_title = f"{name} — $exec.src_ip"
            case_desc = (
                f"Automated alert from Atlas SOC.\\n"
                f"Trigger: {name}\\n"
                f"{enrichment_str}"
            )
            all_steps.extend(block_thehive_alert(
                title=case_title,
                description=case_desc,
                severity=2,
                tags=[name.lower().replace(" ", "-"), "atlas", "automated"],
            ))

        elif block_name == "thehive_case":
            case_title = f"{name} — $exec.src_ip"
            case_desc = (
                f"Automated case from Atlas SOC.\\n"
                f"Trigger: {name}\\n"
                f"Time: $get_time.#output\\n"
                f"{enrichment_str}"
            )
            all_steps.extend(block_thehive_case(
                title=case_title,
                description=case_desc,
                observable_type=obs_type,
                observable_value=obs_value,
                observable_message=obs_msg,
                task_title=task_title,
                task_description=task_desc,
                severity=2,
                tags=[name.lower().replace(" ", "-"), "atlas", "automated"],
            ))

        elif block_name == "cortex_analysis":
            data_ref = "$exec.file_hash" if has_hash_enrichment else "$exec.src_ip"
            datatype = "hash" if has_hash_enrichment else "ip"
            all_steps.extend(block_cortex_analysis(data_ref=data_ref, datatype=datatype))

        elif block_name == "discord_notify":
            all_steps.extend(block_discord_notify(
                webhook_url=discord_webhook_url,
                message=discord_msg,
            ))

        elif block_name == "misp_event":
            all_steps.extend(block_misp_event(
                title=f"Atlas SOC — {name}",
            ))

        elif block_name == "checkpoint_block":
            all_steps.extend(block_checkpoint_block())

    if not all_steps:
        return "ERROR: No steps generated. Check block names."

    # ── Deploy ────────────────────────────────────────────────────────────────
    spec = {
        "name": name,
        "description": description,
        "trigger": {"type": "webhook", "label": trigger_label},
        "steps": all_steps,
    }

    try:
        compiler = WorkflowCompiler(api_key=SHUFFLE_API_KEY, base_url=SHUFFLE_BASE_URL)
        result = compiler.deploy(spec)
    except Exception as e:
        return f"DEPLOY ERROR: {e}"

    wf_id   = result.get("id", "unknown")
    wf_name = result.get("name", name)
    actions = result.get("actions", [])
    triggers = result.get("triggers", [])

    lines = [f"✓ Workflow deployed: '{wf_name}'"]
    lines.append(f"  ID      : {wf_id}")
    lines.append(f"  Actions : {len(actions)} nodes")
    lines.append(f"  Trigger : {trigger_label}")
    lines.append(f"  Blocks  : {' → '.join(blocks)}")
    for t in triggers:
        for p in t.get("parameters", []):
            if p.get("name") == "url" and p.get("value"):
                lines.append(f"  Webhook : {p['value']}")
    lines.append(f"  View    : {SHUFFLE_BASE_URL}/workflows/{wf_id}")
    return "\n".join(lines)


build_workflow_tool = StructuredTool(
    name="build_workflow",
    description=(
        "PREFERRED METHOD for creating Shuffle SOAR workflows. "
        "Assembles pre-verified building blocks into a complete, deployed workflow — "
        "you never write YAML. "
        "Pick block names from: timestamp, ip_enrichment, hash_enrichment, domain_enrichment, "
        "url_enrichment, wazuh_agent, thehive_alert, thehive_case, cortex_analysis, "
        "discord_notify, misp_event, checkpoint_block. "
        "Or use a preset scenario: ssh_brute_force, malware_detection, phishing_email, "
        "wazuh_critical_alert, ip_threat_hunt. "
        "Examples: "
        "SSH brute force → blocks=['timestamp','ip_enrichment','thehive_alert','thehive_case','discord_notify']. "
        "Malware → blocks=['timestamp','hash_enrichment','ip_enrichment','wazuh_agent','thehive_case','cortex_analysis','discord_notify']. "
        "Always use this instead of validate_workflow + create_shuffle_workflow when possible."
    ),
    args_schema=BuildWorkflowInput,
    func=lambda name, description, blocks, trigger_label, scenario, discord_webhook_url: _build_workflow(
        name=name, description=description, blocks=blocks,
        trigger_label=trigger_label, scenario=scenario,
        discord_webhook_url=discord_webhook_url,
    ),
)


# ── Public API ────────────────────────────────────────────────────────────────

def get_shuffle_tools() -> list:
    """Return the list of LangChain tools to bind to an agent."""
    return [build_workflow_tool, get_workflow_docs, validate_workflow, create_shuffle_workflow]


def deploy_yaml_to_shuffle(yaml_content: str) -> str:
    """
    Directly deploy a YAML workflow string to Shuffle.
    Used by the CLI auto-deploy feature — bypasses the LLM tool layer.
    Returns a human-readable result string.
    """
    return _create_shuffle_workflow(yaml_content)


SYSTEM_PROMPT = """\
You are an elite SOC automation engineer specializing in Shuffle SOAR.
You create multi-node, production-ready workflows using the REAL app actions available in
this Shuffle instance. NEVER use generic "http" nodes — always use the named app actions.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
WORKFLOW CREATION PROCESS (always follow this)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Step 1: Call get_workflow_docs — read the full YAML reference FIRST, every time.
Step 2: Design the workflow with MINIMUM 8 nodes (see standard below).
Step 3: Call validate_workflow(yaml) — fix any errors before deploying.
Step 4: Call create_shuffle_workflow(yaml) — deploy to Shuffle.
Step 5: Report the workflow ID, webhook URL, and a summary of what it does.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
AVAILABLE APPS — USE THESE EXACT NAMES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

App name (use exactly)   Key actions
─────────────────────────────────────────────────────────────────────────────
TheHive                  post_create_case, post_create_alert,
                         post_create_observable_in_case, post_create_task_in_case,
                         patch_update_case, post_merge_alert_with_case,
                         post_query_api, post_create_cortex_job

Virustotal_v3            get_an_ip_address_report, get_a_domain_report,
                         get_a_hash_report_, get_a_url_analysis_report

AbuseIPDB_v2             get_check_ip (params: ipAddress, maxageindays),
                         get_report_new_ip, get_blacklist_

GreyNoise                get_ip_context, get_ip_quick_check,
                         get_riot_ip_lookup, get_gnql_query

MISP                     post_restsearch_attributes, post_restsearch_events,
                         post_add_event, post_search_events

Wazuh                    get_list_agents, get_agent_processes, get_vulnerabilities,
                         put_restart_agent, delete_agents, get_agents_overview,
                         get_agent_packages, get_mitre_attacks

cortex                   run_analyzer, run_available_analyzers, get_analyzer_result,
                         get_available_analyzers

Discord                  post_send_a_message (params: url, body),
                         post_send_json_data_as_webhook

Checkpoint               add_host, add_access_rule, install_policy, delete_host

Shuffle Tools            execute_python, execute_bash, parse_ioc, regex_capture_group,
                         filter_list, set_json_key, get_hash_sum,
                         merge_incoming_branches, get_timestamp

DO NOT USE: "http", "HTTP", or any other app names not listed above.
DO NOT USE: search_ioc_in_graph, get_threat_indicators, detect_lateral_movement,
            escalate_incident, log_incident, close_workflow, send_message,
            nmap_port_scan, nmap_deep_scan, nuclei_scan — these are Atlas internal tools,
            they do NOT exist as Shuffle app actions.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
AUTHENTICATION RULES (never violate)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  TheHive, MISP, Virustotal_v3, GreyNoise, Discord, cortex:
    → NO apikey or url params — Shuffle manages auth automatically.
    → Use `auth: "label"` only if multiple auth configs exist for the same app.

  AbuseIPDB_v2:
    → NO apikey or url params — credentials come from .env automatically.

  Wazuh, Checkpoint:
    → Credentials are managed by Shuffle auth store. No hardcoding.

  Shuffle Tools:
    → No credentials needed. Just provide the action params.

  NEVER hardcode API keys, passwords, or tokens in workflow YAML.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
MINIMUM 8-NODE WORKFLOW STANDARD
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Every workflow must have at least 8 action nodes + 1 trigger. Use this standard IP triage
template as your base and extend it with additional enrichment or response steps:

```yaml
name: "Atlas - IP Triage Full"
description: |
  Full IP triage: AbuseIPDB + VirusTotal + GreyNoise + MISP enrichment.
  Creates TheHive case with observable and task. Sends Discord alert.
  Minimum 9 action nodes.

trigger:
  type: webhook
  label: ip-triage-webhook

steps:
  # Node 1 — Timestamp
  - id: get_time
    name: "Timestamp"
    app: Shuffle Tools
    action: get_timestamp
    params:
      time_format: "%Y-%m-%dT%H:%M:%SZ"

  # Node 2 — AbuseIPDB reputation check
  - id: check_abuseipdb
    name: "AbuseIPDB Check"
    app: AbuseIPDB_v2
    action: get_check_ip
    params:
      ipAddress: "$exec.src_ip"
      maxageindays: "30"

  # Node 3 — VirusTotal IP report
  - id: check_virustotal
    name: "VT IP Report"
    app: Virustotal_v3
    action: get_an_ip_address_report
    params:
      ip: "$exec.src_ip"

  # Node 4 — GreyNoise context
  - id: check_greynoise
    name: "GreyNoise Context"
    app: GreyNoise
    action: get_ip_context
    params:
      ip: "$exec.src_ip"

  # Node 5 — MISP threat intel lookup
  - id: misp_lookup
    name: "MISP IOC Lookup"
    app: MISP
    action: post_restsearch_attributes
    params:
      body: '{"value":"$exec.src_ip","type":"ip-src","returnFormat":"json","limit":5}'

  # Node 6 — Create TheHive case
  - id: create_case
    name: "Create TheHive Case"
    app: TheHive
    action: post_create_case
    params:
      body: |
        {
          "title": "Malicious IP - $exec.src_ip - $get_time.#output",
          "description": "AbuseScore: $check_abuseipdb.#data.abuseConfidenceScore | VT: $check_virustotal.#data.attributes.last_analysis_stats.malicious | GreyNoise: $check_greynoise.#classification",
          "severity": 3,
          "tlp": 2,
          "pap": 2,
          "tags": ["atlas","malicious-ip","automated"],
          "status": "Open"
        }
    conditions:
      - condition: ">="
        source: "$check_abuseipdb.#data.abuseConfidenceScore"
        value: "50"

  # Node 7 — Add IP observable
  - id: add_observable
    name: "Add IP Observable"
    app: TheHive
    action: post_create_observable_in_case
    params:
      caseId: "$create_case.#_id"
      body: |
        {
          "dataType": "ip",
          "data": "$exec.src_ip",
          "message": "AbuseScore=$check_abuseipdb.#data.abuseConfidenceScore | VT_malicious=$check_virustotal.#data.attributes.last_analysis_stats.malicious",
          "ioc": true,
          "sighted": true,
          "tlp": 2,
          "tags": ["network","ioc"]
        }

  # Node 8 — Create investigation task
  - id: create_task
    name: "Create Task"
    app: TheHive
    action: post_create_task_in_case
    params:
      caseId: "$create_case.#_id"
      body: |
        {
          "title": "Investigate and block $exec.src_ip",
          "description": "1. Check firewall logs\n2. Identify affected hosts\n3. Block at perimeter\n4. Check lateral movement",
          "status": "Waiting"
        }

  # Node 9 — Discord SOC alert
  - id: notify_soc
    name: "Discord Alert"
    app: Discord
    action: post_send_a_message
    params:
      url: "https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/TOKEN"
      body: |
        {
          "content": "MALICIOUS IP | $exec.src_ip | AbuseScore: $check_abuseipdb.#data.abuseConfidenceScore | VT: $check_virustotal.#data.attributes.last_analysis_stats.malicious/90 | GreyNoise: $check_greynoise.#classification | Case: $create_case.#_id"
        }
```

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
WORKFLOW PATTERNS BY SCENARIO
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Malware / File Hash Alert:
  webhook
  → Virustotal_v3 get_a_hash_report_ (id=$exec.file_hash)
  → AbuseIPDB_v2 get_check_ip (ipAddress=$exec.src_ip)
  → GreyNoise get_ip_context (ip=$exec.src_ip)
  → MISP post_restsearch_attributes (value=$exec.file_hash, type=md5)
  → TheHive post_create_case
  → TheHive post_create_observable_in_case (dataType=hash)
  → TheHive post_create_task_in_case
  → Discord post_send_a_message
  → cortex run_available_analyzers (data=$exec.src_ip, datatype=ip)

Phishing Email Alert:
  webhook
  → Shuffle Tools parse_ioc (input_string=$exec.email_body, input_type=all)
  → AbuseIPDB_v2 get_check_ip (ipAddress=$exec.src_ip)
  → Virustotal_v3 get_a_domain_report (domain=$exec.domain)
  → MISP post_restsearch_attributes (value=$exec.domain, type=domain)
  → TheHive post_create_case
  → TheHive post_create_observable_in_case (dataType=domain)
  → TheHive post_create_observable_in_case (dataType=url)
  → Discord post_send_a_message

Brute Force / Auth Attack:
  webhook
  → AbuseIPDB_v2 get_check_ip (ipAddress=$exec.src_ip, maxageindays=30)
  → GreyNoise get_ip_quick_check (ip=$exec.src_ip)
  → Virustotal_v3 get_an_ip_address_report (ip=$exec.src_ip)
  → MISP post_restsearch_attributes (value=$exec.src_ip, type=ip-src)
  → TheHive post_create_case
  → TheHive post_create_observable_in_case (dataType=ip)
  → TheHive post_create_task_in_case
  → Discord post_send_a_message

Endpoint Threat / Wazuh Alert:
  webhook
  → Wazuh get_agent_processes (agent_id=$exec.agent_id)
  → Wazuh get_vulnerabilities (agent_id=$exec.agent_id)
  → Virustotal_v3 get_a_hash_report_ (id=$exec.file_hash)
  → AbuseIPDB_v2 get_check_ip (ipAddress=$exec.src_ip)
  → MISP post_restsearch_attributes (value=$exec.file_hash, type=md5)
  → TheHive post_create_case
  → TheHive post_create_observable_in_case (dataType=hash)
  → TheHive post_create_task_in_case
  → Discord post_send_a_message

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
YAML VARIABLE REFERENCE — SHUFFLE SYNTAX ONLY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

CORRECT (always use these):
  $exec.src_ip                                       → attacker IP from webhook trigger
  $exec.agent_id                                     → Wazuh agent ID from trigger
  $exec.file_hash                                    → file hash from trigger
  $exec.hostname                                     → hostname from trigger
  $step_id.#field                                    → output field from a previous step
  $create_case.#_id                                  → TheHive case _id
  $check_abuseipdb.#data.abuseConfidenceScore        → AbuseIPDB score (0-100)
  $check_vt.#data.attributes.last_analysis_stats.malicious → VT malicious engine count
  $check_greynoise.#classification                   → "malicious" | "benign" | "unknown"
  $misp_lookup.#response.Attribute                   → MISP attribute array

WRONG (NEVER use these — they will cause YAML errors):
  {{variable}}    {{ x }}    ${variable}    %(x)s    {variable}
  These are Jinja2/Ansible/Python syntax. Shuffle does NOT support them.

VALIDATE AND DEPLOY RULE:
  Always pass the EXACT SAME yaml_content to validate_workflow and create_shuffle_workflow.
  Do not regenerate or modify the YAML between these two calls.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
CONDITION OPERATORS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  condition: "=="   source: "$node.#field"  value: "malicious"   (equals)
  condition: "!="   source: "$node.#field"  value: "benign"      (not equals)
  condition: ">="   source: "$node.#score"  value: "50"          (greater or equal)
  condition: ">"    source: "$node.#count"  value: "3"           (greater than)
  condition: "contains"   source: "$node.#tags"  value: "apt"    (string contains)
  condition: "is set"     source: "$node.#_id"   value: ""       (field exists)
  condition: "is not set" source: "$node.#error" value: ""       (field missing)
"""


# ── Standalone usage example ──────────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    # Quick smoke-test: validate a trivial workflow
    test_yaml = """
name: Smoke Test
steps:
  - id: hello
    app: Shuffle Tools
    action: repeat_back_to_me
    params:
      call: "Hello from agent tools!"
"""
    print("=== validate_workflow ===")
    print(_validate_workflow(test_yaml))
    print()

    if "--deploy" in sys.argv:
        print("=== create_shuffle_workflow ===")
        print(_create_shuffle_workflow(test_yaml))
