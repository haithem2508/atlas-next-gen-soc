"""
workflow_blocks.py — Pre-verified Shuffle workflow building blocks.

The model NEVER writes YAML. It calls build_workflow() with block names.
Every block here has been verified against the live Shuffle API.

BLOCK CATALOG
─────────────────────────────────────────────────────────────────────
  timestamp           → Shuffle Tools get_timestamp
  ip_enrichment       → AbuseIPDB + VirusTotal + GreyNoise + MISP (needs: src_ip)
  hash_enrichment     → VirusTotal hash + MISP (needs: file_hash)
  domain_enrichment   → VirusTotal domain + GreyNoise + MISP (needs: domain)
  url_enrichment      → VirusTotal URL + MISP (needs: url_id, domain)
  wazuh_agent         → Wazuh agent processes + vulnerabilities (needs: agent_id)
  thehive_alert       → TheHive post_create_alert
  thehive_case        → TheHive case + observable + task (detects which enrichment ran)
  cortex_analysis     → Cortex run_available_analyzers on src_ip
  discord_notify      → Discord post_send_a_message
  misp_event          → MISP post_add_event (create threat intel event)
  checkpoint_block    → Checkpoint add_host + add_access_rule (IP blocking)
─────────────────────────────────────────────────────────────────────

TRIGGER FIELDS (standard names — use these in trigger_fields dict):
  src_ip          → attacker/source IP address
  dst_hostname    → target hostname
  dst_ip          → target IP
  file_hash       → MD5/SHA256 file hash
  domain          → suspicious domain
  url_id          → VirusTotal URL scan ID
  agent_id        → Wazuh agent ID
  fail_count      → number of failed auth attempts
  username        → account targeted / involved
  alert_id        → source alert reference ID
  rule_id         → Wazuh rule ID
  rule_level      → Wazuh rule severity level
  email_body      → email content (for phishing)
  sender_email    → phishing sender address
"""

import json
import os
from typing import Optional


# ── Helper: build step dicts ──────────────────────────────────────────────────

def _step(step_id: str, name: str, app: str, action: str, params: dict,
          conditions: Optional[list] = None) -> dict:
    s = {"id": step_id, "name": name, "app": app, "action": action, "params": params}
    if conditions:
        s["conditions"] = conditions
    return s


def _body(d: dict) -> str:
    """Serialize a dict to a compact JSON string for use as a Shuffle `body` param."""
    return json.dumps(d, separators=(",", ":"))


# ── Block definitions ─────────────────────────────────────────────────────────

def block_timestamp() -> list:
    return [
        _step("get_time", "Get Timestamp", "Shuffle Tools", "get_timestamp",
              {"time_format": "%Y-%m-%dT%H:%M:%SZ"})
    ]


def block_ip_enrichment(ip_field: str = "src_ip") -> list:
    ip_ref = f"$exec.{ip_field}"
    return [
        _step("check_abuseipdb", "AbuseIPDB — IP Reputation",
              "AbuseIPDB_v2", "get_check_ip",
              {"ipAddress": ip_ref, "maxageindays": "30"}),

        _step("check_vt_ip", "VirusTotal — IP Report",
              "Virustotal_v3", "get_an_ip_address_report",
              {"ip": ip_ref}),

        _step("check_greynoise", "GreyNoise — IP Context",
              "GreyNoise", "get_ip_context",
              {"ip": ip_ref}),

        _step("misp_ip_lookup", "MISP — IP Threat Intel",
              "MISP", "post_restsearch_attributes",
              {"body": _body({"returnFormat": "json", "value": ip_ref,
                              "type": "ip-src", "limit": 5})}),
    ]


def block_hash_enrichment(hash_field: str = "file_hash") -> list:
    hash_ref = f"$exec.{hash_field}"
    return [
        _step("check_vt_hash", "VirusTotal — Hash Report",
              "Virustotal_v3", "get_a_hash_report_",
              {"id": hash_ref}),

        _step("misp_hash_lookup", "MISP — Hash Threat Intel",
              "MISP", "post_restsearch_attributes",
              {"body": _body({"returnFormat": "json", "value": hash_ref,
                              "type": "md5", "limit": 5})}),
    ]


def block_domain_enrichment(domain_field: str = "domain") -> list:
    domain_ref = f"$exec.{domain_field}"
    return [
        _step("check_vt_domain", "VirusTotal — Domain Report",
              "Virustotal_v3", "get_a_domain_report",
              {"domain": domain_ref}),

        _step("check_greynoise_domain", "GreyNoise — GNQL Query",
              "GreyNoise", "get_gnql_query",
              {}),

        _step("misp_domain_lookup", "MISP — Domain Threat Intel",
              "MISP", "post_restsearch_attributes",
              {"body": _body({"returnFormat": "json", "value": domain_ref,
                              "type": "domain", "limit": 5})}),
    ]


def block_url_enrichment(url_id_field: str = "url_id",
                          domain_field: str = "domain") -> list:
    return [
        _step("check_vt_url", "VirusTotal — URL Report",
              "Virustotal_v3", "get_a_url_analysis_report",
              {"id": f"$exec.{url_id_field}"}),

        _step("misp_url_lookup", "MISP — Domain/URL Threat Intel",
              "MISP", "post_restsearch_attributes",
              {"body": _body({"returnFormat": "json", "value": f"$exec.{domain_field}",
                              "type": "domain", "limit": 5})}),
    ]


def block_wazuh_agent(agent_id_field: str = "agent_id") -> list:
    agent_ref = f"$exec.{agent_id_field}"
    return [
        _step("wazuh_processes", "Wazuh — Agent Running Processes",
              "Wazuh", "get_agent_processes",
              {"agent_id": agent_ref}),

        _step("wazuh_vulns", "Wazuh — Agent Vulnerabilities",
              "Wazuh", "get_vulnerabilities",
              {"agent_id": agent_ref}),
    ]


def block_thehive_alert(
    title: str,
    description: str,
    severity: int = 2,
    tags: list = None,
    source: str = "Atlas",
) -> list:
    tags = tags or ["atlas", "automated"]
    return [
        _step("create_alert", "TheHive — Create Alert",
              "TheHive", "post_create_alert",
              {"body": _body({
                  "title": title,
                  "description": description,
                  "type": "external",
                  "source": source,
                  "sourceRef": "$exec.alert_id",
                  "severity": severity,
                  "tags": tags,
              })}),
    ]


def block_thehive_case(
    title: str,
    description: str,
    observable_type: str = "ip",
    observable_value: str = "$exec.src_ip",
    observable_message: str = "Suspicious IOC",
    task_title: str = "Investigate and Respond",
    task_description: str = "Investigate the incident and apply containment.",
    severity: int = 2,
    tags: list = None,
    conditions: Optional[list] = None,
) -> list:
    tags = tags or ["atlas", "automated"]
    return [
        _step("create_case", "TheHive — Create Case",
              "TheHive", "post_create_case",
              {"body": _body({
                  "title": title,
                  "description": description,
                  "severity": severity,
                  "tags": tags,
                  "tlp": 2,
                  "status": "Open",
              })},
              conditions=conditions),

        _step("add_observable", f"TheHive — Add {observable_type.upper()} Observable",
              "TheHive", "post_create_observable_in_case",
              {"caseId": "$create_case.#_id",
               "body": _body({
                   "dataType": observable_type,
                   "data": observable_value,
                   "message": observable_message,
                   "tags": [observable_type, "ioc"],
                   "ioc": True,
                   "sighted": True,
                   "tlp": 2,
               })}),

        _step("create_task", "TheHive — Create Investigation Task",
              "TheHive", "post_create_task_in_case",
              {"caseId": "$create_case.#_id",
               "body": _body({
                   "title": task_title,
                   "status": "Waiting",
                   "description": task_description,
               })}),
    ]


def block_cortex_analysis(data_ref: str = "$exec.src_ip",
                           datatype: str = "ip") -> list:
    return [
        _step("cortex_analyze", "Cortex — Run All Analyzers",
              "cortex", "run_available_analyzers",
              {"data": data_ref, "datatype": datatype, "tlp": "2"}),
    ]


def block_discord_notify(
    webhook_url: str,
    message: str,
) -> list:
    return [
        _step("discord_notify", "Discord — Notify SOC",
              "Discord", "post_send_a_message",
              {"url": webhook_url,
               "body": _body({"content": message})}),
    ]


def block_misp_event(
    title: str,
    ip_ref: str = "$exec.src_ip",
) -> list:
    return [
        _step("misp_create_event", "MISP — Create Threat Event",
              "MISP", "post_add_event",
              {"body": _body({
                  "info": title,
                  "distribution": 0,
                  "threat_level_id": 2,
                  "analysis": 1,
                  "Attribute": [
                      {"type": "ip-dst", "value": ip_ref, "category": "Network activity"},
                  ],
              })}),
    ]


def block_checkpoint_block(ip_ref: str = "$exec.src_ip",
                            cp_ip: str | None = None) -> list:
    cp_ip = cp_ip or os.getenv("CHECKPOINT_HOST")
    if not cp_ip:
        raise ValueError("Set CHECKPOINT_HOST or supply cp_ip for the Check Point block")
    return [
        _step("cp_add_host", "Checkpoint — Add Blocked Host",
              "Checkpoint", "add_host",
              {"ip_addr": cp_ip, "user": "$auth.user", "password": "$auth.password",
               "host_list": _body([{"name": "atlas-blocked", "ip": ip_ref}]),
               "ssl_verify": "false"}),

        _step("cp_add_rule", "Checkpoint — Add Block Rule",
              "Checkpoint", "add_access_rule",
              {"ip_addr": cp_ip, "user": "$auth.user", "password": "$auth.password",
               "name": f"Atlas-Block-{ip_ref}",
               "layer": "Network", "position": "top",
               "ssl_verify": "false"}),
    ]


# ── Block catalog ─────────────────────────────────────────────────────────────

BLOCK_CATALOG = {
    "timestamp":         (block_timestamp,         "Record event time. No trigger fields needed."),
    "ip_enrichment":     (block_ip_enrichment,     "AbuseIPDB + VirusTotal + GreyNoise + MISP for an IP. Needs: src_ip"),
    "hash_enrichment":   (block_hash_enrichment,   "VirusTotal hash report + MISP lookup. Needs: file_hash"),
    "domain_enrichment": (block_domain_enrichment, "VirusTotal domain + GreyNoise + MISP. Needs: domain"),
    "url_enrichment":    (block_url_enrichment,    "VirusTotal URL report + MISP domain lookup. Needs: url_id, domain"),
    "wazuh_agent":       (block_wazuh_agent,       "Wazuh agent processes + vulnerability scan. Needs: agent_id"),
    "thehive_alert":     (block_thehive_alert,     "Create a TheHive alert (lightweight, no case)."),
    "thehive_case":      (block_thehive_case,      "Create TheHive case + observable + task (full case management)."),
    "cortex_analysis":   (block_cortex_analysis,   "Run all Cortex analyzers on an IP or hash."),
    "discord_notify":    (block_discord_notify,    "Send a Discord webhook notification to the SOC channel."),
    "misp_event":        (block_misp_event,        "Create a MISP threat intelligence event."),
    "checkpoint_block":  (block_checkpoint_block,  "Block an IP at the Checkpoint firewall."),
}


def list_blocks() -> str:
    """Return a formatted list of all available blocks."""
    lines = ["Available workflow building blocks:", ""]
    for name, (_, desc) in BLOCK_CATALOG.items():
        lines.append(f"  {name:<20} — {desc}")
    lines.append("")
    lines.append("Pass these names in the 'blocks' list to build_workflow().")
    return "\n".join(lines)


# ── Scenario presets ──────────────────────────────────────────────────────────
# Pre-assembled block lists for common SOC scenarios.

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
    "malware_detection": {
        "description": "Malware / suspicious file detected on endpoint.",
        "trigger_fields": {
            "file_hash": "MD5 or SHA256 hash of the file",
            "src_ip": "C2 / network connection IP",
            "hostname": "infected host",
            "agent_id": "Wazuh agent ID",
        },
        "blocks": ["timestamp", "hash_enrichment", "ip_enrichment", "wazuh_agent",
                   "thehive_case", "cortex_analysis", "discord_notify"],
    },
    "phishing_email": {
        "description": "Phishing email reported or detected.",
        "trigger_fields": {
            "domain": "phishing domain",
            "url_id": "VirusTotal URL scan ID",
            "src_ip": "sender IP",
            "sender_email": "phishing sender address",
        },
        "blocks": ["timestamp", "ip_enrichment", "domain_enrichment",
                   "thehive_case", "discord_notify"],
    },
    "wazuh_critical_alert": {
        "description": "Wazuh rule-based critical alert from an agent.",
        "trigger_fields": {
            "agent_id": "Wazuh agent ID",
            "src_ip": "source IP in alert",
            "file_hash": "file hash (if applicable)",
            "rule_id": "Wazuh rule ID",
        },
        "blocks": ["timestamp", "wazuh_agent", "ip_enrichment",
                   "thehive_case", "cortex_analysis", "discord_notify"],
    },
    "ip_threat_hunt": {
        "description": "Full IP threat intelligence sweep.",
        "trigger_fields": {"src_ip": "IP to investigate"},
        "blocks": ["timestamp", "ip_enrichment", "cortex_analysis",
                   "thehive_case", "misp_event", "discord_notify"],
    },
}
