"""
re_tools.py
-----------
LangChain StructuredTools for the Atlas reverse-engineering module.

Each tool calls the RE microservice (re-service/re_api.py) and returns an
LLM-ready string. Mirrors the audit_tools.py / scanning-tools pattern.

Configuration
-------------
Set RE_API_URL to point at the running RE service.
Defaults to http://127.0.0.1:5055.

Phase 1 tools:
    re_list_indicators  — list quarantined samples (hashes + file-type)
    re_triage_sample    — fast static triage of one sample
"""

import os
import time
import requests
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

_API_BASE = os.getenv("RE_API_URL", "http://127.0.0.1:5055").rstrip("/")
_TIMEOUT  = int(os.getenv("RE_API_TIMEOUT", "120"))
# How long an agent tool will wait for a Ghidra analysis to finish before
# telling the model to ask again. Ghidra auto-analysis of a large binary is slow.
_ANALYZE_WAIT = int(os.getenv("RE_ANALYZE_WAIT", "420"))


# ── Shared HTTP helpers ──────────────────────────────────────────────────────

def _request(method: str, endpoint: str, **kw) -> dict:
    url = f"{_API_BASE}{endpoint}"
    try:
        resp = requests.request(method, url, timeout=_TIMEOUT, **kw)
        resp.raise_for_status()
    except requests.exceptions.ConnectionError:
        raise RuntimeError(
            f"Cannot reach the Atlas RE service at {_API_BASE}. "
            "Make sure re-service/re_api.py is running (port 5055)."
        )
    except requests.exceptions.Timeout:
        raise RuntimeError(f"RE service timed out after {_TIMEOUT}s.")
    except requests.exceptions.HTTPError as exc:
        try:
            detail = resp.json().get("detail", str(exc))
        except Exception:
            detail = str(exc)
        raise RuntimeError(f"RE service error: {detail}")
    return resp.json()


# ── Tool 1 — list indicators ─────────────────────────────────────────────────

def _list_indicators() -> str:
    data = _request("GET", "/indicators")
    files = data.get("files", [])
    if not files:
        return ("The indicators folder is empty — no suspicious samples to analyze yet. "
                f"(Folder: {data.get('indicators_dir')})")
    lines = [f"{data['count']} sample(s) in the indicators folder:\n"]
    for f in files:
        lines.append(
            f"• {f['filename']}  ({f['size']} bytes)\n"
            f"    type:   {f['file_type']}\n"
            f"    sha256: {f['sha256']}"
        )
    return "\n".join(lines)


re_list_indicators = StructuredTool.from_function(
    func=_list_indicators,
    name="re_list_indicators",
    description=(
        "List the suspected-malicious files currently in the Atlas 'indicators' "
        "quarantine folder, with each file's size, magic file-type, and SHA256 hash. "
        "Use this first when the analyst asks about samples to reverse-engineer or "
        "wants to know what is awaiting analysis. Takes no arguments."
    ),
)


# ── Tool 2 — triage a sample ─────────────────────────────────────────────────

class TriageInput(BaseModel):
    filename: str = Field(
        description=(
            "Exact filename of a sample inside the indicators folder "
            "(as shown by re_list_indicators). Must be a bare filename, "
            "no path. Example: 'payload.bin'"
        )
    )


def _triage_sample(filename: str) -> str:
    data = _request("POST", "/triage", json={"filename": filename})
    return data.get("summary", str(data))


re_triage_sample = StructuredTool.from_function(
    func=_triage_sample,
    name="re_triage_sample",
    description=(
        "Run fast static triage on ONE sample in the indicators folder. Returns the "
        "magic file-type, size, MD5/SHA256 hashes, Shannon entropy (flags likely "
        "packed/encrypted binaries when entropy is high), and notable embedded strings "
        "(URLs, paths, suspicious API names, kernel-module indicators). "
        "The sample is never executed — this is static analysis only. "
        "Use after re_list_indicators to get a first look at a specific file. "
        "Input: the exact filename."
    ),
    args_schema=TriageInput,
)


# ── Deep static analysis (Ghidra) ─────────────────────────────────────────────
# These tools share one helper that ensures the sample has been put through
# Ghidra (kicking the background job and polling to completion if needed), so the
# model can call any of them and get a result without orchestrating the job.

class _SampleInput(BaseModel):
    filename: str = Field(
        description=("Exact filename of a sample inside the indicators folder "
                     "(as shown by re_list_indicators). Bare filename, no path.")
    )


def _ensure_analyzed(filename: str) -> None:
    """Trigger Ghidra analysis if not cached, then block until done (or raise)."""
    start = _request("POST", "/analyze", json={"filename": filename})
    if start.get("status") == "done":
        return
    deadline = time.time() + _ANALYZE_WAIT
    while time.time() < deadline:
        time.sleep(3)
        st = _request("GET", "/analyze/status", params={"filename": filename})
        status = st.get("status")
        if status == "done":
            return
        if status == "error":
            raise RuntimeError(f"Ghidra analysis failed: {st.get('error', 'unknown error')}")
    raise RuntimeError(
        f"Ghidra is still analyzing '{filename}' after {_ANALYZE_WAIT}s. "
        "Tell the analyst it's a large binary and to ask again shortly."
    )


def _static_analysis(filename: str) -> str:
    _ensure_analyzed(filename)
    data = _request("GET", "/analysis/summary", params={"filename": filename})
    return data.get("summary", str(data))


re_static_analysis = StructuredTool.from_function(
    func=_static_analysis,
    name="re_static_analysis",
    description=(
        "Run FULL deep static analysis on ONE sample using Ghidra (decompilation, "
        "auto-analysis). Returns an overview: format/architecture, entry point, "
        "capability tags, a KERNEL-CAPABLE verdict (flags LKM/rootkit/eBPF code that "
        "must not be detonated), RWX memory regions, top syscalls, and IOC counts. "
        "The sample is never executed. This is the entry point for reverse "
        "engineering — run it before re_decompile_function / re_syscall_trace / "
        "re_memory_map / re_capabilities. First run on a binary can take a minute. "
        "Input: the exact filename."
    ),
    args_schema=_SampleInput,
)


class _DecompileInput(BaseModel):
    filename: str = Field(description="Exact filename of a sample in the indicators folder.")
    function: str = Field(
        default="",
        description=("Name of the function to decompile (e.g. 'main', 'FUN_00401120'). "
                     "Leave empty to list all analyzed function names first."),
    )


def _decompile_function(filename: str, function: str = "") -> str:
    _ensure_analyzed(filename)
    params = {"filename": filename}
    if function:
        params["function"] = function
    data = _request("GET", "/analysis/decompile", params=params)
    if "functions" in data:                       # listing mode
        funcs = data["functions"]
        lines = [f"{len(funcs)} functions in {filename} (name — size — syscalls?):"]
        for f in funcs[:120]:
            mark = "  ⚡syscalls" if f.get("has_syscalls") else ""
            lines.append(f"  {f.get('name')}  ({f.get('size')} B){mark}")
        lines.append("\nAsk to decompile one by name to see its C and disassembly.")
        return "\n".join(lines)
    c = data.get("decompiled") or "(no decompilation available)"
    disasm = data.get("disasm", [])
    out = [f"### {data.get('name')} @ {data.get('entry')}  {data.get('signature','')}",
           "```c", c, "```"]
    if disasm:
        out.append(f"Disassembly ({len(disasm)} instructions, first 60):")
        out += [f"  {d['addr']}: {d['text']}" for d in disasm[:60]]
    return "\n".join(out)


re_decompile_function = StructuredTool.from_function(
    func=_decompile_function,
    name="re_decompile_function",
    description=(
        "Show the Ghidra-decompiled C source and disassembly of ONE function in a "
        "sample, so you can explain what it does. Call with an empty function name "
        "first to list every analyzed function, then call again with a specific name. "
        "Runs Ghidra analysis automatically if needed. Inputs: filename, function."
    ),
    args_schema=_DecompileInput,
)


def _syscall_trace(filename: str) -> str:
    _ensure_analyzed(filename)
    data = _request("GET", "/analysis/syscalls", params={"filename": filename})
    text = data.get("text", "")
    mermaid = data.get("mermaid", "")
    out = [text]
    if mermaid:
        out.append("\nSyscall flow diagram (Mermaid — functions → syscalls; "
                   "kernel-space syscalls are highlighted):\n```mermaid")
        out.append(mermaid)
        out.append("```")
    return "\n".join(out)


re_syscall_trace = StructuredTool.from_function(
    func=_syscall_trace,
    name="re_syscall_trace",
    description=(
        "Map the syscalls a sample makes (from static analysis of its code) and "
        "return both a ranked syscall summary AND a Mermaid flow diagram of which "
        "functions invoke which syscalls, with kernel-space syscalls highlighted. "
        "Use this to explain the sample's behaviour and reason over the diagram. "
        "Runs Ghidra analysis automatically if needed. Input: the exact filename."
    ),
    args_schema=_SampleInput,
)


def _memory_map(filename: str) -> str:
    _ensure_analyzed(filename)
    data = _request("GET", "/analysis/memorymap", params={"filename": filename})
    return data.get("text", str(data))


re_memory_map = StructuredTool.from_function(
    func=_memory_map,
    name="re_memory_map",
    description=(
        "Return the sample's memory map — every section/segment with its address "
        "range, size and read/write/execute permissions, flagging suspicious "
        "writable+executable (RWX) regions common in packers. "
        "Runs Ghidra analysis automatically if needed. Input: the exact filename."
    ),
    args_schema=_SampleInput,
)


def _capabilities(filename: str) -> str:
    _ensure_analyzed(filename)
    data = _request("GET", "/analysis/capabilities", params={"filename": filename})
    caps = data.get("capabilities", {})
    iocs = data.get("iocs", {})
    lines = [f"Capabilities for {filename}: {', '.join(caps.get('tags', [])) or 'none detected'}"]
    if caps.get("kernel_capable"):
        lines.append("⛔ KERNEL-CAPABLE — do NOT detonate (no microVM tier yet):")
        lines += [f"    • {r}" for r in caps.get("kernel_reasons", [])]
    for cap, ev in (caps.get("details") or {}).items():
        lines.append(f"  {cap}: " + "; ".join(ev[:6]))
    ioc_lines = [f"  {k}: {', '.join(v[:8])}" for k, v in iocs.items() if v]
    if ioc_lines:
        lines.append("IOCs extracted:")
        lines += ioc_lines
    return "\n".join(lines)


re_capabilities = StructuredTool.from_function(
    func=_capabilities,
    name="re_capabilities",
    description=(
        "Summarise a sample's capabilities (network, exec, process-injection, "
        "kernel-module, crypto, anti-analysis, …) derived from its syscalls and "
        "imports, give the KERNEL-CAPABLE detonation verdict, and list extracted "
        "IOCs (URLs, IPs, domains, paths). Use for a fast 'what can this do / is it "
        "safe to detonate' read. Runs Ghidra analysis automatically if needed. "
        "Input: the exact filename."
    ),
    args_schema=_SampleInput,
)


# Convenience export for registration in callbackWrapper.py
RE_TOOLS = [
    re_list_indicators,
    re_triage_sample,
    re_static_analysis,
    re_decompile_function,
    re_syscall_trace,
    re_memory_map,
    re_capabilities,
]
