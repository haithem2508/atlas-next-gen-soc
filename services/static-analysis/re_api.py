"""
Atlas Reverse-Engineering microservice — FastAPI on port 5055.

A separate process from the chat backend so that heavy analysis jobs
(Ghidra decompilation, sandbox detonation — added in later phases) never
block the UI. The agent's `re_*` LangChain tools call these endpoints.

SAFETY MODEL
------------
Files under INDICATORS_DIR are treated as untrusted / potentially malicious:
  • They are NEVER executed by this service (Phase 1 is static-only).
  • All filename inputs are resolved and confined to INDICATORS_DIR — any
    path-traversal attempt (``..``, absolute paths, symlinks escaping the
    folder) is rejected.
  • Files are read in binary mode only; nothing is interpreted or run.

Phase 1 endpoints (binutils + stdlib only — no heavy deps):
    GET  /health       — liveness
    GET  /indicators   — list samples with hashes + file-type
    POST /triage       — type, hashes, entropy, notable strings for one sample
"""

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import traceback
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, UploadFile, File
from pydantic import BaseModel, Field

import syscall_tables as _sc

# ── Configuration ────────────────────────────────────────────────────────────
# Default to services/analyst/indicators relative to this file:
#   re-service/re_api.py  →  ../backend/indicators
_DEFAULT_INDICATORS = (Path(__file__).resolve().parent.parent
                       / "analyst" / "indicators")
INDICATORS_DIR = Path(os.getenv("INDICATORS_DIR", str(_DEFAULT_INDICATORS))).resolve()
INDICATORS_DIR.mkdir(parents=True, exist_ok=True)

MAX_TRIAGE_BYTES = int(os.getenv("RE_MAX_TRIAGE_BYTES", str(64 * 1024 * 1024)))  # 64 MB
MAX_UPLOAD_BYTES = int(os.getenv("RE_MAX_UPLOAD_BYTES", str(256 * 1024 * 1024)))  # 256 MB
STRINGS_LIMIT    = int(os.getenv("RE_STRINGS_LIMIT", "120"))   # notable strings returned
MIN_STR_LEN      = 6

# ── Ghidra (deep static analysis) configuration ──────────────────────────────
GHIDRA_HOME    = os.getenv("GHIDRA_HOME", "/opt/ghidra")
JAVA_HOME      = os.getenv("JAVA_HOME", "/usr/lib/jvm/java-21-openjdk")
GHIDRA_SCRIPTS = Path(__file__).resolve().parent / "ghidra_scripts"
CACHE_DIR      = Path(os.getenv("RE_CACHE_DIR",
                                str(Path(__file__).resolve().parent / "re_cache"))).resolve()
CACHE_DIR.mkdir(parents=True, exist_ok=True)
# Ghidra projects are scratch — kept off the indicators folder, cleaned per-run.
GHIDRA_PROJ_ROOT = Path(os.getenv("RE_GHIDRA_PROJ", str(Path(tempfile.gettempdir()) / "atlas_ghidra")))
GHIDRA_PROJ_ROOT.mkdir(parents=True, exist_ok=True)

GHIDRA_TIMEOUT   = int(os.getenv("RE_GHIDRA_TIMEOUT", "900"))    # seconds, headless cap
GHIDRA_MAX_FUNCS = int(os.getenv("RE_GHIDRA_MAX_FUNCS", "600"))
GHIDRA_MAX_DECOMP_CHARS  = int(os.getenv("RE_GHIDRA_MAX_DECOMP", "12000"))
GHIDRA_MAX_INSNS_PER_FUNC = int(os.getenv("RE_GHIDRA_MAX_INSNS", "800"))

app = FastAPI(title="Atlas RE Service", version="0.2")


# ── Path safety ──────────────────────────────────────────────────────────────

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


def _sanitize_upload_name(name: str) -> str:
    """Reduce an uploaded filename to a safe flat basename inside the folder."""
    base = os.path.basename(name or "").strip().replace("\x00", "")
    # keep only a conservative charset; collapse anything else to underscore
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    base = base.lstrip(".") or "sample"          # never hidden/empty
    return base[:200]


def _unique_path(name: str) -> Path:
    """Return a non-colliding destination path inside INDICATORS_DIR."""
    dest = INDICATORS_DIR / name
    if not dest.exists():
        return dest
    stem = dest.stem
    suffix = dest.suffix
    i = 1
    while True:
        cand = INDICATORS_DIR / f"{stem}_{i}{suffix}"
        if not cand.exists():
            return cand
        i += 1


# ── Static helpers (no execution of the sample) ──────────────────────────────

def _hashes(path: Path) -> dict:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            md5.update(chunk); sha1.update(chunk); sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def _shannon_entropy(path: Path, cap: int = 8 * 1024 * 1024) -> float:
    """Shannon entropy (0–8 bits/byte). >7.0 suggests packing/encryption."""
    counts = Counter()
    total = 0
    with path.open("rb") as f:
        while total < cap:
            chunk = f.read(min(1024 * 1024, cap - total))
            if not chunk:
                break
            counts.update(chunk)
            total += len(chunk)
    if total == 0:
        return 0.0
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    return round(entropy, 3)


def _file_type(path: Path) -> str:
    """`file -b` magic-based type. Does not execute the sample."""
    if not shutil.which("file"):
        return "unknown (file utility not installed)"
    try:
        out = subprocess.run(["file", "-b", str(path)],
                             capture_output=True, text=True, timeout=15)
        return out.stdout.strip() or "unknown"
    except Exception as e:
        return f"unknown ({e})"


def _notable_strings(path: Path, limit: int = STRINGS_LIMIT) -> dict:
    """ASCII + wide strings via `strings`. Heuristic-flag interesting ones."""
    result = {"ascii": [], "interesting": []}
    if not shutil.which("strings"):
        return result
    try:
        ascii_out = subprocess.run(
            ["strings", "-a", "-n", str(MIN_STR_LEN), str(path)],
            capture_output=True, text=True, timeout=30,
        ).stdout.splitlines()
    except Exception:
        ascii_out = []

    # Heuristic markers worth surfacing to the analyst / AI
    markers = (
        "http://", "https://", "/bin/", "/etc/", "/tmp/", "/dev/", "cmd.exe",
        "powershell", "CreateProcess", "VirtualAlloc", "LoadLibrary", "socket",
        "connect", "init_module", "kallsyms", ".ko", "ptrace", "/proc/",
        "chmod", "wget", "curl", "base64", "ssh", "passwd", "shadow",
    )
    seen = set()
    for s in ascii_out:
        s = s.strip()
        if not s or s in seen:
            continue
        seen.add(s)
        if any(m.lower() in s.lower() for m in markers) and len(result["interesting"]) < limit:
            result["interesting"].append(s)

    result["ascii"] = ascii_out[:limit]
    return result


def _stat_info(path: Path) -> dict:
    st = path.stat()
    return {"size": st.st_size, "mtime": int(st.st_mtime)}


# ── Models ───────────────────────────────────────────────────────────────────

class TriageRequest(BaseModel):
    filename: str = Field(description="Name of a file inside the indicators/ folder")


# ── Endpoints ────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "service": "atlas-re", "indicators_dir": str(INDICATORS_DIR)}


@app.get("/indicators")
def list_indicators():
    """List every sample in the indicators folder with hashes + file-type."""
    items = []
    for p in sorted(INDICATORS_DIR.iterdir(), key=lambda x: -x.stat().st_mtime
                    if x.is_file() else 0):
        if not p.is_file() or p.name in (".gitkeep", "README.md"):
            continue
        info = _stat_info(p)
        items.append({
            "filename":  p.name,
            "size":      info["size"],
            "mtime":     info["mtime"],
            "sha256":    _hashes(p)["sha256"],
            "file_type": _file_type(p),
        })
    return {"indicators_dir": str(INDICATORS_DIR), "count": len(items), "files": items}


@app.post("/upload")
async def upload(file: UploadFile = File(...)):
    """
    Accept a dropped/selected file and store it in the indicators folder.
    The file is written to disk only — NEVER executed. Name is sanitized to a
    flat basename and de-duplicated so an upload can't overwrite anything.
    """
    safe_name = _sanitize_upload_name(file.filename or "sample")
    dest = _unique_path(safe_name)

    size = 0
    sha256 = hashlib.sha256()
    try:
        with dest.open("wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    out.close()
                    dest.unlink(missing_ok=True)
                    raise HTTPException(
                        status_code=413,
                        detail=f"Upload exceeds size cap ({MAX_UPLOAD_BYTES} bytes)",
                    )
                sha256.update(chunk)
                out.write(chunk)
    except HTTPException:
        raise
    except Exception as e:
        dest.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Upload failed: {e}")

    return {
        "status":    "ok",
        "filename":  dest.name,
        "size":      size,
        "sha256":    sha256.hexdigest(),
        "file_type": _file_type(dest),
    }


@app.post("/triage")
def triage(req: TriageRequest):
    """Fast first-look triage of one sample — type, hashes, entropy, strings."""
    path = _safe_sample_path(req.filename)
    info = _stat_info(path)
    if info["size"] > MAX_TRIAGE_BYTES:
        raise HTTPException(status_code=413,
                            detail=f"Sample exceeds triage size cap ({MAX_TRIAGE_BYTES} bytes)")

    hashes  = _hashes(path)
    ftype   = _file_type(path)
    entropy = _shannon_entropy(path)
    strings = _notable_strings(path)
    packed  = entropy >= 7.0

    # LLM-ready summary text
    lines = [
        f"# Triage: {req.filename}",
        f"- File type : {ftype}",
        f"- Size      : {info['size']} bytes",
        f"- SHA256    : {hashes['sha256']}",
        f"- MD5       : {hashes['md5']}",
        f"- Entropy   : {entropy} / 8.0" + ("  (high - likely packed/encrypted)" if packed else ""),
    ]
    if strings["interesting"]:
        lines.append(f"- Notable strings ({len(strings['interesting'])}):")
        lines += [f"    • {s}" for s in strings["interesting"][:40]]
    summary = "\n".join(lines)

    return {
        "filename":     req.filename,
        "file_type":    ftype,
        "size":         info["size"],
        "hashes":       hashes,
        "entropy":      entropy,
        "likely_packed": packed,
        "strings":      strings,
        "summary":      summary,
    }


# ══════════════════════════════════════════════════════════════════════════════
#  PHASE 2 — Deep static analysis (Ghidra headless)
#
#  POST /analyze kicks a background Ghidra job (serialized — one at a time, it is
#  RAM-heavy). The Java export script (ghidra_scripts/ExportAnalysis.java) dumps
#  structural facts to JSON; everything below enriches that into capability tags,
#  a kernel-capable verdict, IOCs, a syscall diagram and a memory map, then caches
#  the result per-sha256 so re-analysis is instant. Samples are NEVER executed —
#  Ghidra is pure static analysis.
# ══════════════════════════════════════════════════════════════════════════════

# Import-name → capability hints (libc / common API surface). Matched as substrings.
_IMPORT_CAPS = {
    "network":        ("socket", "connect", "bind", "listen", "accept", "recvfrom",
                       "sendto", "gethostbyname", "getaddrinfo", "inet_addr", "inet_pton"),
    "exec":           ("system", "execve", "execv", "execl", "execlp", "popen", "posix_spawn"),
    "dynamic_load":   ("dlopen", "dlsym", "dlmopen"),
    "process_inject": ("ptrace", "process_vm_writev", "process_vm_readv"),
    "crypto":         ("EVP_", "AES_", "RSA_", "CRYPTO_", "SSL_", "BCryptEncrypt", "CryptEncrypt"),
    "memory_exec":    ("mmap", "mprotect", "memfd_create", "VirtualAlloc", "VirtualProtect"),
    "persistence":    ("crontab", "mount", "setuid", "setgid"),
    "anti_analysis":  ("ptrace", "personality", "prctl"),
}

# String markers that betray kernel-space / rootkit code even without syscalls.
_KERNEL_STR_MARKERS = (
    "init_module", "finit_module", "delete_module", "create_module",
    "/dev/kmsg", "kallsyms", "vmlinux", "register_kprobe", "kprobe",
    "kallsyms_lookup_name", ".ko", "lkm", "netfilter", "ftrace",
)

# ── Job registry (Ghidra runs serialized — it is memory-heavy) ───────────────
_JOBS: dict = {}
_JOBS_LOCK = threading.Lock()
_EXEC = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ghidra")


def _cache_path(sha: str) -> Path:
    return CACHE_DIR / f"{sha}.json"


# File-magic substrings Ghidra CAN load (compiled binaries / objects / firmware).
# NB: bare "executable" is intentionally absent — `file` labels shebang scripts
# "… script, ASCII text executable", which must NOT be treated as binaries.
_ANALYZABLE_MARKERS = ("elf", "pe32", "pe32+", "mach-o", "ms-dos", "relocatable",
                       "shared object", "object file", "coff", "intel hex",
                       ".net assembly", "dos executable")
# Magic that unambiguously means "not a compiled binary".
_NON_BINARY_MARKERS = ("ascii text", "unicode text", "utf-8 text", " script",
                       "source", "program text", "html", "json", "xml", "csv",
                       "image data", "pdf document", "zip archive", "tar archive")


def _analyzable_reason(path: Path) -> str:
    """Return '' if Ghidra can load this file, else a friendly reason it can't."""
    ft_raw = _file_type(path)
    ft = ft_raw.lower()
    if any(m in ft for m in _NON_BINARY_MARKERS) and not any(m in ft for m in _ANALYZABLE_MARKERS):
        return (f"'{path.name}' is not a compiled binary ({ft_raw}). "
                "Ghidra deep static analysis only applies to executables/object files "
                "(ELF, PE, Mach-O, …). For scripts and text, use Triage instead.")
    if any(m in ft for m in _ANALYZABLE_MARKERS):
        return ""
    return (f"'{path.name}' does not look like a Ghidra-loadable binary ({ft_raw}). "
            "Deep static analysis supports ELF/PE/Mach-O executables and object files. "
            "Try Triage for a first look.")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ── Ghidra headless runner ───────────────────────────────────────────────────

def _analyze_headless(sample_path: Path, out_json: Path) -> str:
    """Run analyzeHeadless on one sample; ExportAnalysis.java writes out_json."""
    headless = Path(GHIDRA_HOME) / "support" / "analyzeHeadless"
    if not headless.exists():
        raise RuntimeError(
            f"Ghidra not found at GHIDRA_HOME={GHIDRA_HOME}. "
            "Install Ghidra and set GHIDRA_HOME, or run start_atlas.sh which checks it."
        )
    env = os.environ.copy()
    env["JAVA_HOME"] = JAVA_HOME
    env["PATH"] = f"{JAVA_HOME}/bin:" + env.get("PATH", "")

    proj_dir = tempfile.mkdtemp(prefix="gh_", dir=str(GHIDRA_PROJ_ROOT))
    cmd = [
        str(headless), proj_dir, "atlas_re",
        "-import", str(sample_path), "-overwrite",
        "-scriptPath", str(GHIDRA_SCRIPTS),
        "-postScript", "ExportAnalysis.java", str(out_json),
        str(GHIDRA_MAX_FUNCS), str(GHIDRA_MAX_DECOMP_CHARS), str(GHIDRA_MAX_INSNS_PER_FUNC),
        "-deleteProject",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=GHIDRA_TIMEOUT, env=env)
    finally:
        shutil.rmtree(proj_dir, ignore_errors=True)

    if not out_json.exists():
        tail = (proc.stdout or "")[-2000:] + "\n" + (proc.stderr or "")[-1000:]
        raise RuntimeError(f"Ghidra produced no output (rc={proc.returncode}).\n{tail}")
    return proc.stdout or ""


# ── Enrichment: raw structural JSON → analyst-ready analysis ─────────────────

def _extract_iocs(strings_list: list) -> dict:
    blob = "\n".join(strings_list)
    urls   = sorted(set(re.findall(r'\bhttps?://[^\s"\'<>\\)]+', blob)))[:60]
    emails = sorted(set(re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', blob)))[:40]
    ipv4_raw = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', blob)
    ipv4 = sorted({ip for ip in ipv4_raw if all(0 <= int(o) <= 255 for o in ip.split("."))})[:60]
    in_urls = " ".join(urls)
    # ELF/DWARF/section name fragments that look domain-ish but aren't.
    _elf_tokens = {"gnu", "note", "notes", "debug", "comment", "plt", "got", "bss",
                   "dynsym", "dynstr", "symtab", "strtab", "shstrtab", "rela", "rel",
                   "eh", "eh_frame", "text", "data", "rodata", "init", "fini", "interp",
                   "dynamic", "hash", "gcc", "glibc", "so", "ld", "tbss", "tdata",
                   "property", "build", "abi", "stapsdt", "gccmajor", "annobin", "sysdeps"}
    domains = sorted({
        d.lower() for d in re.findall(r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b', blob)
        if not re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', d)
        and d.lower() not in in_urls
        and not d.lower().endswith((".so", ".dll", ".exe", ".dylib", ".c", ".h", ".py", ".o"))
        and not (set(d.lower().split(".")) & _elf_tokens)
    })[:60]
    paths = sorted({
        p for p in re.findall(r'(?:/[A-Za-z0-9._\-]+){2,}/?', blob)
        if p not in in_urls                                   # not the path part of a URL
        and not p.lower().endswith((".c", ".h", ".cpp", ".cc", ".py"))  # build/source paths
    })[:60]
    return {"urls": urls, "ipv4": ipv4, "domains": domains,
            "emails": emails, "paths": paths}


def _derive_capabilities(syscall_names: set, imports: list, strings_list: list,
                         file_type: str) -> dict:
    details = defaultdict(list)

    # 1) from resolved syscalls
    for cap, names in _sc.CAPABILITY_SYSCALLS.items():
        hit = sorted(syscall_names & names)
        if hit:
            details[cap] += [f"syscall: {n}" for n in hit]

    # 2) from imported / external symbols
    imps_lower = [i for i in imports if i]
    for cap, needles in _IMPORT_CAPS.items():
        for imp in imps_lower:
            il = imp.lower()
            if any(n.lower() in il for n in needles):
                details[cap].append(f"import: {imp}")
    for cap in list(details):                       # de-dup + cap length
        details[cap] = sorted(set(details[cap]))[:12]

    # 3) kernel-capable verdict
    kernel_reasons = []
    for tag in _sc.KERNEL_CAPABLE_TAGS:
        if tag in details:
            kernel_reasons.append(f"{tag} capability ({', '.join(details[tag][:3])})")
    blob_lower = "\n".join(strings_list).lower()
    for m in _KERNEL_STR_MARKERS:
        if m in blob_lower:
            kernel_reasons.append(f"kernel string marker: '{m}'")
    if file_type and ("relocatable" in file_type.lower() or "kernel" in file_type.lower()):
        kernel_reasons.append(f"file type: {file_type}")
    kernel_reasons = sorted(set(kernel_reasons))[:10]

    return {
        "tags": sorted(details.keys()),
        "details": dict(details),
        "kernel_capable": bool(kernel_reasons),
        "kernel_reasons": kernel_reasons,
    }


def _build_memory_map(blocks: list) -> dict:
    rwx = [b["name"] for b in blocks if b.get("r") and b.get("w") and b.get("x")]
    lines = ["Memory map (sections / segments):"]
    for b in blocks:
        perms = ("r" if b.get("r") else "-") + ("w" if b.get("w") else "-") + \
                ("x" if b.get("x") else "-")
        flag = "  <-- RWX (suspicious)" if b["name"] in rwx else ""
        lines.append(f"  {b['start']}–{b['end']}  {perms}  {b['size']:>10} B  "
                     f"{b['name']}{flag}")
    if rwx:
        lines.append(f"\n⚠ {len(rwx)} writable+executable region(s): {', '.join(rwx)} "
                     "— common in packers / self-modifying code.")
    return {"blocks": blocks, "rwx_blocks": rwx, "text": "\n".join(lines)}


def _sanitize_node(s: str) -> str:
    return re.sub(r'[^A-Za-z0-9_]', '_', s)[:40] or "n"


def _build_syscalls(raw_sites: list, arch_bits: int) -> dict:
    sites, by_func, counts, cap_of = [], defaultdict(list), Counter(), {}
    for s in raw_sites:
        name = _sc.name_for(arch_bits, s.get("number", -1))
        site = {"addr": s.get("addr"), "function": s.get("function"),
                "number": s.get("number"), "name": name, "insn": s.get("insn")}
        sites.append(site)
        counts[name] += 1
        if name not in by_func[s.get("function")]:
            by_func[s.get("function")].append(name)

    # capability per syscall name (first matching group)
    for name in counts:
        for cap, names in _sc.CAPABILITY_SYSCALLS.items():
            if name in names:
                cap_of[name] = cap
                break

    summary = [{"name": n, "count": c, "capability": cap_of.get(n, "")}
               for n, c in counts.most_common()]

    # Mermaid flow diagram — self-contained theme so it looks good wherever it's
    # rendered; also the text the AI reasons over. Function nodes are rounded
    # rectangles, syscalls are stadium pills, kernel-space syscalls are red.
    mer = [
        "%%{init: {'theme':'base','themeVariables':{"
        "'fontFamily':'JetBrains Mono, monospace','fontSize':'12px',"
        "'primaryColor':'#15212e','primaryTextColor':'#e6edf3','primaryBorderColor':'#33485c',"
        "'lineColor':'#5b7186'},'flowchart':{'curve':'basis','nodeSpacing':46,"
        "'rankSpacing':74,'padding':16,'useMaxWidth':true}}}%%",
        "flowchart LR",
        "  classDef func fill:#15212e,stroke:#3b82f6,stroke-width:1px,color:#dbeafe;",
        "  classDef sys fill:#1f2937,stroke:#7c8b9a,color:#e5e7eb;",
        "  classDef kern fill:#3a141b,stroke:#ef4444,stroke-width:1.5px,color:#fecaca;",
    ]
    top_funcs = sorted(by_func.items(), key=lambda kv: -len(kv[1]))[:12]
    sys_seen = {}
    for fi, (fn, names) in enumerate(top_funcs):
        fid = f"F{fi}"
        mer.append(f'  {fid}("{(fn or "?")[:30]}"):::func')
        for nm in names[:10]:
            sid = "S_" + _sanitize_node(nm)
            if sid not in sys_seen:
                kern = any(nm in _sc.CAPABILITY_SYSCALLS[t] for t in _sc.KERNEL_CAPABLE_TAGS)
                cls = "kern" if kern else "sys"
                mer.append(f'  {sid}(["{nm}"]):::{cls}')
                sys_seen[sid] = True
            mer.append(f"  {fid} --> {sid}")
    mermaid = "\n".join(mer)

    lines = [f"Syscall sites: {len(sites)} across {len(by_func)} function(s)."]
    if summary:
        lines.append("Most frequent:")
        for s in summary[:20]:
            cap = f"  [{s['capability']}]" if s["capability"] else ""
            lines.append(f"  {s['count']:>3}×  {s['name']}{cap}")
    return {"sites": sites, "summary": summary, "by_function": dict(by_func),
            "mermaid": mermaid, "text": "\n".join(lines)}


def _build_summary(e: dict) -> str:
    m, caps, mm, sysd = e["meta"], e["capabilities"], e["memory_map"], e["syscalls"]
    iocs = e["iocs"]
    L = [f"# Deep static analysis: {e['filename']}",
         f"- Format    : {m.get('format')}  ({m.get('processor')}, {m.get('pointer_bits')}-bit)",
         f"- File type : {e.get('file_type')}",
         f"- Entry     : {m.get('entry') or '?'}   Functions: {m.get('function_count')}",
         f"- SHA256    : {e['sha256']}"]
    if caps["kernel_capable"]:
        L.append("\n⛔ KERNEL-CAPABLE — touches kernel space; must NOT be detonated "
                 "until the microVM tier exists.")
        L += [f"    • {r}" for r in caps["kernel_reasons"]]
    if caps["tags"]:
        L.append(f"\nCapabilities: {', '.join(caps['tags'])}")
    if mm["rwx_blocks"]:
        L.append(f"RWX memory regions: {', '.join(mm['rwx_blocks'])}")
    if sysd["summary"]:
        top = ", ".join(f"{s['name']}({s['count']})" for s in sysd["summary"][:8])
        L.append(f"Top syscalls: {top}")
    ioc_bits = [f"{k}={len(v)}" for k, v in iocs.items() if v]
    if ioc_bits:
        L.append("IOCs: " + ", ".join(ioc_bits))
    L.append(f"\n{len(e['functions'])} functions decompiled (Ghidra). "
             "Ask to decompile a specific function by name for its C + disassembly.")
    return "\n".join(L)


def _enrich(raw: dict, sha: str, filename: str, sample_path: Path) -> dict:
    meta = raw.get("meta", {})
    arch_bits = int(meta.get("pointer_bits", 64) or 64)
    file_type = _file_type(sample_path)
    strings_list = _notable_strings(sample_path)["ascii"]
    imports = raw.get("imports", [])

    syscalls = _build_syscalls(raw.get("syscall_sites", []), arch_bits)
    syscall_names = {s["name"] for s in syscalls["sites"]}
    capabilities = _derive_capabilities(syscall_names, imports, strings_list, file_type)
    memory_map = _build_memory_map(raw.get("memory_blocks", []))
    iocs = _extract_iocs(strings_list)

    funcs = raw.get("functions", [])
    syscall_funcs = set(syscalls["by_function"].keys())
    function_index = [
        {"name": f.get("name"), "entry": f.get("entry"), "size": f.get("size"),
         "insn_count": f.get("insn_count"), "signature": f.get("signature"),
         "has_syscalls": f.get("name") in syscall_funcs}
        for f in funcs
    ]

    enriched = {
        "schema": 2,
        "sha256": sha,
        "filename": filename,
        "analyzed_at": _now_iso(),
        "meta": meta,
        "file_type": file_type,
        "memory_map": memory_map,
        "imports": imports,
        "functions": funcs,                 # full bodies — cached, sliced on demand
        "function_index": function_index,   # light list for the UI sidebar
        "syscalls": syscalls,
        "capabilities": capabilities,
        "iocs": iocs,
    }
    enriched["summary"] = _build_summary(enriched)
    return enriched


def _light(enriched: dict) -> dict:
    """UI payload — drop heavy per-function bodies, keep the function index."""
    out = {k: v for k, v in enriched.items() if k != "functions"}
    return out


# ── Background job runner ────────────────────────────────────────────────────

def _do_analysis(sha: str, filename: str, sample_path: Path):
    with _JOBS_LOCK:
        _JOBS[sha].update(status="running", started=_now_iso())
    out_json = CACHE_DIR / f"_raw_{sha}.json"
    try:
        log = _analyze_headless(sample_path, out_json)
        raw = json.loads(out_json.read_text())
        enriched = _enrich(raw, sha, filename, sample_path)
        _cache_path(sha).write_text(json.dumps(enriched))
        with _JOBS_LOCK:
            _JOBS[sha].update(status="done", finished=_now_iso(),
                              functions=len(enriched["functions"]))
    except subprocess.TimeoutExpired:
        with _JOBS_LOCK:
            _JOBS[sha].update(status="error", finished=_now_iso(),
                              error=f"Ghidra exceeded {GHIDRA_TIMEOUT}s timeout")
    except Exception as exc:
        with _JOBS_LOCK:
            _JOBS[sha].update(status="error", finished=_now_iso(),
                              error=f"{exc}", trace=traceback.format_exc()[-1500:])
    finally:
        out_json.unlink(missing_ok=True)


def _resolve_sha(filename: str = None, sha: str = None) -> str:
    if sha:
        if not re.fullmatch(r'[0-9a-fA-F]{64}', sha):
            raise HTTPException(status_code=400, detail="Invalid sha256")
        return sha.lower()
    if filename:
        return _hashes(_safe_sample_path(filename))["sha256"]
    raise HTTPException(status_code=400, detail="Provide filename or sha")


def _load_enriched(filename: str = None, sha: str = None) -> dict:
    sha = _resolve_sha(filename, sha)
    cp = _cache_path(sha)
    if not cp.exists():
        raise HTTPException(status_code=409,
                            detail="Sample not analyzed yet — POST /analyze first.")
    return json.loads(cp.read_text())


# ── Models ───────────────────────────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    filename: str = Field(description="Name of a file inside the indicators/ folder")
    force: bool = Field(default=False, description="Re-run even if cached")


# ── Endpoints ────────────────────────────────────────────────────────────────

@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    """Kick a background Ghidra analysis (or report the cached result)."""
    path = _safe_sample_path(req.filename)
    sha = _hashes(path)["sha256"]
    if _cache_path(sha).exists() and not req.force:
        return {"sha": sha, "status": "done", "cached": True}
    reason = _analyzable_reason(path)
    if reason:                       # not a binary — fail fast with a clear message
        with _JOBS_LOCK:
            _JOBS[sha] = {"status": "error", "filename": req.filename,
                          "error": reason, "finished": _now_iso()}
        return {"sha": sha, "status": "error", "error": reason}
    with _JOBS_LOCK:
        job = _JOBS.get(sha)
        if job and job["status"] in ("queued", "running"):
            return {"sha": sha, "status": job["status"], "cached": False}
        _JOBS[sha] = {"status": "queued", "filename": req.filename,
                      "queued": _now_iso()}
        if req.force:
            _cache_path(sha).unlink(missing_ok=True)
    _EXEC.submit(_do_analysis, sha, req.filename, path)
    return {"sha": sha, "status": "queued", "cached": False}


@app.get("/analyze/status")
def analyze_status(filename: str = None, sha: str = None):
    sha = _resolve_sha(filename, sha)
    if _cache_path(sha).exists():
        with _JOBS_LOCK:
            job = _JOBS.get(sha, {})
        return {"sha": sha, "status": "done", **{k: job[k] for k in
                ("functions",) if k in job}}
    with _JOBS_LOCK:
        job = _JOBS.get(sha)
    if not job:
        return {"sha": sha, "status": "absent"}
    return {"sha": sha, **job}


@app.get("/analysis")
def get_analysis(filename: str = None, sha: str = None):
    """Full UI payload (function bodies stripped — fetch those via /decompile)."""
    return _light(_load_enriched(filename, sha))


@app.get("/analysis/summary")
def get_summary(filename: str = None, sha: str = None):
    e = _load_enriched(filename, sha)
    return {"summary": e["summary"]}


@app.get("/analysis/syscalls")
def get_syscalls(filename: str = None, sha: str = None):
    e = _load_enriched(filename, sha)
    return e["syscalls"]


@app.get("/analysis/memorymap")
def get_memorymap(filename: str = None, sha: str = None):
    e = _load_enriched(filename, sha)
    return e["memory_map"]


@app.get("/analysis/capabilities")
def get_capabilities(filename: str = None, sha: str = None):
    e = _load_enriched(filename, sha)
    return {"capabilities": e["capabilities"], "iocs": e["iocs"]}


@app.get("/analysis/decompile")
def get_decompile(filename: str = None, sha: str = None, function: str = None):
    """One function's decompiled C + disassembly, or the function list."""
    e = _load_enriched(filename, sha)
    if not function:
        return {"functions": e["function_index"]}
    fn = function.strip()
    for f in e["functions"]:
        if f.get("name") == fn:
            return f
    # tolerant match (case-insensitive / substring)
    for f in e["functions"]:
        if fn.lower() in (f.get("name") or "").lower():
            return f
    raise HTTPException(status_code=404,
                        detail=f"No function '{function}'. See /analysis/decompile for the list.")


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("RE_API_PORT", "5055"))
    uvicorn.run(app, host="0.0.0.0", port=port)
