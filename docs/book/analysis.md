# Static binary analysis

`services/static-analysis` is a separate FastAPI service on port 5055 that examines suspicious files **without ever executing them**.

```mermaid
flowchart LR
  U["upload"] --> I[("indicators/")]
  I --> T["triage<br/>file · hashes · entropy · strings"]
  I --> A["/analyze"] --> J["single-worker<br/>job queue"] --> G["Ghidra headless<br/>ExportAnalysis.java"]
  G --> R["raw JSON"] --> E["Python enrichment"] --> C[("cache by SHA-256")]
```

## Safety first

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/re_api.py#L78-L94"><code>re_api.py</code> · lines 78–94</a></div>

```python
def _sanitize_upload_name(name: str) -> str:
    """Reduce an uploaded filename to a safe flat basename inside the folder."""
    base = os.path.basename(name or "").strip().replace("\x00", "")
    # keep only a conservative charset; collapse anything else to underscore
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    base = base.lstrip(".") or "sample"          # never hidden/empty
    return base[:200]
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/re_api.py#L97-L103"><code>re_api.py</code> · lines 97–103</a></div>

Uploads are streamed with a 256 MB cap and never overwrite an existing sample.

## Triage

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/re_api.py#L131-L145"><code>re_api.py</code> · lines 131–145</a></div>

Entropy at or above 7.0 bits per byte marks a file as likely packed or encrypted.

## Deep analysis as a job

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/re_api.py#L700-L722"><code>re_api.py</code> · lines 700–722</a></div>

| Status | Meaning |
| --- | --- |
| `absent` | No cache, no job |
| `queued`, `running` | Wait |
| `done` | Results available |
| `error` | Not a loadable binary, timeout (900 s) or Ghidra failure |

## Division of labour: Java extracts, Python interprets

The Ghidra script emits only structural facts: functions with decompiled C and disassembly, memory blocks, imports and syscall sites. For each syscall instruction it scans back through a small ring buffer for the number loaded into `EAX`/`RAX`.

```java
String mnem = insn.getMnemonicString();
boolean isSys = "SYSCALL".equalsIgnoreCase(mnem)
        || "SYSENTER".equalsIgnoreCase(mnem)
        || ("INT".equalsIgnoreCase(mnem) && insn.toString().toLowerCase().contains("0x80"));
if (isSys) {
    long sysNum = -1;
    // back-scan the ring buffer for a "MOV (E|R)AX, imm"
    for (int k = 0; k < window.length; k++) {
        Instruction prev = window[(wpos - 1 - k + window.length) % window.length];
        if (prev == null) continue;
        if (!"MOV".equalsIgnoreCase(prev.getMnemonicString())) continue;
        Register r0 = prev.getRegister(0);
        if (r0 == null) continue;
        String rn = r0.getName().toUpperCase();
        if (!rn.equals("EAX") && !rn.equals("RAX") && !rn.equals("AL")) continue;
        Scalar sc = prev.getScalar(1);
        if (sc != null) { sysNum = sc.getUnsignedValue(); break; }
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/ghidra_scripts/ExportAnalysis.java#L185-L201"><code>ExportAnalysis.java</code> · lines 185–201</a></div>

## Capability tagging and a safety verdict

```python
# Syscalls that meaningfully raise the threat profile, grouped by capability.
# Used by re_api.py to derive capability tags + the kernel_capable flag.
CAPABILITY_SYSCALLS = {
    "kernel_module": {"init_module", "finit_module", "delete_module",
                      "create_module", "get_kernel_syms", "query_module"},
    "ebpf":          {"bpf"},
    "kexec":         {"kexec_load", "kexec_file_load"},
    "process_inject": {"ptrace", "process_vm_writev", "process_vm_readv"},
    "exec":          {"execve", "execveat"},
    "network":       {"socket", "connect", "bind", "listen", "accept",
                      "accept4", "sendto", "recvfrom", "sendmsg", "recvmsg"},
    "privilege":     {"setuid", "setgid", "setresuid", "setresgid",
                      "setfsuid", "capset"},
    "persistence":   {"mount", "chroot", "pivot_root", "swapon"},
    "anti_analysis": {"ptrace", "personality", "prctl", "seccomp"},
    "memory_exec":   {"mmap", "mprotect", "memfd_create"},
}

# Capabilities that, if present, mean the sample touches kernel space and must
# NOT be detonated until the microVM tier exists.
KERNEL_CAPABLE_TAGS = {"kernel_module", "ebpf", "kexec"}
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/syscall_tables.py#L117-L137"><code>syscall_tables.py</code> · lines 117–137</a></div>

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/re_api.py#L452-L490"><code>re_api.py</code> · lines 452–490</a></div>

`kernel_capable` is deliberately conservative: it marks samples that must not be detonated in an ordinary sandbox. No sandbox is included in this repository.

## Other enrichment

| Output | Content |
| --- | --- |
| Memory map | Sections and permissions; writable and executable regions flagged |
| Syscall view | Sites by function, frequency summary, Mermaid flow diagram |
| IOCs | URLs, IPv4 addresses, domains, emails, paths, with ELF noise filtered |

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/re_api.py#L493-L505"><code>re_api.py</code> · lines 493–505</a></div>

## Agent tools

| Tool | Does |
| --- | --- |
| `re_list_indicators` | List samples with hashes and type |
| `re_triage_sample` | Fast triage |
| `re_static_analysis` | Full overview |
| `re_decompile_function` | One function's C and disassembly |
| `re_syscall_trace` | Statically located syscall sites |
| `re_memory_map` | Memory layout |
| `re_capabilities` | Capability tags and IOCs |

The deep tools hide the job lifecycle from the model:

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/re_tools.py#L130-L147"><code>re_tools.py</code> · lines 130–147</a></div>

## Limits to know

- "Syscall trace" means static sites found by disassembly, not runtime tracing.
- Statically linked or libc-using programs may show few raw syscalls; import hints cover part of that.
- The service has no authentication and listens on all interfaces.
- Strings used for IOC extraction are capped by `RE_STRINGS_LIMIT` (120 by default).
