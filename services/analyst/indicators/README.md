# indicators/

Quarantine drop-folder for **suspected-malicious files** awaiting reverse-engineering
analysis by the Atlas RE module.

## Rules (enforced by the RE microservice)

- Files here are treated as **untrusted / potentially malicious**.
- They are **never executed** by Atlas except inside the isolated sandbox, and
  **never** when statically flagged `kernel_capable` (until the microVM tier exists).
- Every file is hash-indexed (sha256) on read; analysis results are cached per-hash.
- The web UI never serves these files directly — only metadata and analysis output.

## Usage

Drop a sample here (any filename) — or use the dashboard's **Reverse Eng** tab to
drag-and-drop and click **⚙ Analyze (Ghidra)** — then ask the Atlas AI, e.g.:

> "List the indicators and triage the newest sample"
> "Run deep static analysis on payload.bin and extract IOCs"
> "Decompile main in payload.bin and explain what it does"
> "Show the syscall trace for payload.bin and tell me if it's kernel-capable"

**Static analysis tiers:**
- *Triage* (always available): file-type, hashes, entropy, notable strings.
- *Deep static* (Ghidra, port 5055): decompiled C + disassembly per function,
  capability tags, a `kernel_capable` detonation verdict, a syscall-flow diagram,
  a memory map, and IOC extraction. Results cache per-sha256 in `re-service/re_cache/`.

The folder ships **empty** — populate it later.

## Configuration

The location is configurable via the `INDICATORS_DIR` environment variable
(defaults to this folder: `services/analyst/indicators/`).
