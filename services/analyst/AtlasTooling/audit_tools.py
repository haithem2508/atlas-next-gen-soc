"""
scanning_tools.py
-----------------
LangChain StructuredTools that connect to the scanner API server.

Each function hits the corresponding API endpoint and returns the
LLM-ready string directly — no post-processing needed by the agent.

Usage
-----
    from scanning_tools import (
        NmapPortScan,
        NmapDeepScan,
        NucleiScan,
    )

    tools = [NmapPortScan, NmapDeepScan, NucleiScan]
    agent = create_react_agent(llm, tools, prompt)

Configuration
-------------
Set the environment variable SCANNER_API_URL to point at your running
scanner_api.py instance.  Defaults to http://127.0.0.1:5000.

    export SCANNER_API_URL=http://192.0.2.100:5000
"""

import os
import requests
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Base URL — override via env var for remote deployments
# ---------------------------------------------------------------------------

_API_BASE = os.getenv("SCANNER_API_URL", "http://127.0.0.1:5000").rstrip("/")
_TIMEOUT  = int(os.getenv("SCANNER_API_TIMEOUT", "300"))   # seconds


# ---------------------------------------------------------------------------
# Shared HTTP helper
# ---------------------------------------------------------------------------

def _get(endpoint: str, params: dict) -> str:
    """
    Call the scanner API and return the LLM-ready result string.
    Raises RuntimeError on HTTP or network errors so LangChain can
    surface a clean message back to the agent.
    """
    url = f"{_API_BASE}{endpoint}"
    try:
        resp = requests.get(url, params=params, timeout=_TIMEOUT)
        resp.raise_for_status()
    except requests.exceptions.ConnectionError:
        raise RuntimeError(
            f"Cannot reach Scanner API at {_API_BASE}. "
            "Make sure scanner_api.py is running."
        )
    except requests.exceptions.Timeout:
        raise RuntimeError(
            f"Scanner API timed out after {_TIMEOUT}s. "
            "The scan is taking too long — try a narrower target."
        )
    except requests.exceptions.HTTPError as exc:
        # Try to surface the API's own error message
        try:
            detail = resp.json().get("error", str(exc))
        except Exception:
            detail = str(exc)
        raise RuntimeError(f"Scanner API error: {detail}")

    data = resp.json()
    if not data.get("success"):
        raise RuntimeError(f"Scan failed: {data.get('error', 'unknown error')}")

    return data["result"]


# ---------------------------------------------------------------------------
# Tool 1 — Nmap open-port scan
# ---------------------------------------------------------------------------

class NmapPortScanInput(BaseModel):
    target: str = Field(
        description=(
            "IP address or CIDR subnet to scan for open ports. "
            "Examples: '192.0.2.5'  or  '192.0.2.0/24'"
        )
    )


def _nmap_port_scan(target: str) -> str:
    """Hit /api/nmap/ports and return the LLM-ready result."""
    return _get("/api/nmap/ports", {"target": target})


NmapPortScan = StructuredTool.from_function(
    func=_nmap_port_scan,
    name="nmap_port_scan",
    description=(
        "Fast nmap TCP scan that discovers open ports on a single IP address "
        "or an entire subnet (CIDR notation). "
        "Use this first to get a quick picture of what ports are exposed "
        "before running deeper scans. "
        "Input: an IP address like '192.0.2.5' or a range like '192.0.2.0/24'."
    ),
    args_schema=NmapPortScanInput,
)


# ---------------------------------------------------------------------------
# Tool 2 — Nmap deep scan (OS + services)
# ---------------------------------------------------------------------------

class NmapDeepScanInput(BaseModel):
    target: str = Field(
        description=(
            "IP address or CIDR subnet to deep-scan. "
            "The scan will detect open ports, running service versions, "
            "and OS fingerprints. "
            "Examples: '192.0.2.5'  or  '192.0.2.0/24'"
        )
    )


def _nmap_deep_scan(target: str) -> str:
    """Hit /api/nmap/deep and return the LLM-ready result."""
    return _get("/api/nmap/deep", {"target": target})


NmapDeepScan = StructuredTool.from_function(
    func=_nmap_deep_scan,
    name="nmap_deep_scan",
    description=(
        "In-depth nmap scan that fingerprints the OS and detects exact service "
        "versions (e.g. Apache 2.4.52, OpenSSH 8.9) on every open port. "
        "Slower than nmap_port_scan but provides rich context for vulnerability "
        "analysis. Use after nmap_port_scan when you need service details. "
        "Input: an IP address or CIDR range."
    ),
    args_schema=NmapDeepScanInput,
)


# ---------------------------------------------------------------------------
# Tool 3 — Nuclei vulnerability scan
# ---------------------------------------------------------------------------

class NucleiScanInput(BaseModel):
    target: str = Field(
        description=(
            "Target to scan. Can be a URL, IP address, IP:port, or CIDR range. "
            "For web targets prefix with http:// or https://. "
            "For raw network services (SMB, SSH, Redis …) pass the IP or IP:port. "
            "Examples: 'http://192.0.2.5'  '192.0.2.5:445'  '192.0.2.0/24'"
        )
    )
    template: str = Field(
        description=(
            "Nuclei template path or category to run. "
            "Use a specific path for targeted checks or a category directory "
            "for broad coverage. Common values:\n"
            "  'http/cves/'                      — web CVEs\n"
            "  'http/exposures/'                 — exposed panels & files\n"
            "  'http/misconfiguration/'          — web misconfigs\n"
            "  'http/technologies/'              — tech fingerprinting\n"
            "  'javascript/enumeration/smb/'     — SMB enumeration\n"
            "  'javascript/enumeration/ssh/'     — SSH weakness checks\n"
            "  'javascript/default-logins/'      — default credential checks\n"
            "  'javascript/cves/'                — network-layer CVEs\n"
            "  'javascript/'                     — all network checks\n"
            "Defaults to 'http/technologies/' when unsure."
        )
    )


def _nuclei_scan(target: str, template: str) -> str:
    """Hit /api/nuclei and return the LLM-ready result."""
    return _get("/api/nuclei", {"target": target, "template": template})


NucleiScan = StructuredTool.from_function(
    func=_nuclei_scan,
    name="nuclei_scan",
    description=(
        "Nuclei vulnerability scanner. Runs a specific template or template "
        "category against a target and reports findings with severity levels "
        "(critical / high / medium / low / info), CVE IDs, and matched evidence. "
        "Use after nmap scans to check discovered services for known "
        "vulnerabilities and misconfigurations. "
        "Supports web targets (HTTP/HTTPS), raw network services (SMB, SSH, "
        "Redis, MSSQL …), and full subnets."
    ),
    args_schema=NucleiScanInput,
)