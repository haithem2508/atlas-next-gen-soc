# PDF reporting

`templating_engine.py` builds SOC reports with ReportLab: cover page, severity chart, KPI tables, findings, IOCs, timeline, MITRE ATT&CK mapping and recommendations.

## Two entry points, two trust levels

| Tool | Facts come from | Use when |
| --- | --- | --- |
| `create_soc_report` | Live Neo4j queries | You want the report derived from the graph |
| `generate_threat_report` | Arguments supplied by the model | You are summarizing an investigation |

```mermaid
flowchart LR
  A["create_soc_report"] --> B["_fetch_live_data<br/>9 queries"] --> C["_derive_report_data<br/>rules → findings"] --> D["build_pdf"]
  E["generate_threat_report"] --> D
  D --> F["/tmp/atlas_reports/*.pdf"] --> G["SSE report event<br/>and download route"]
```

## Rules turn rows into findings

```python
# ── Finding: Lateral movement ─────────────────────────────────────────────
if raw["lateral"]:
    lat_indicators = [
        f"{r.get('user','?')} — active on {r.get('dev_count','?')} device(s)"
        for r in raw["lateral"]
    ]
    for r in raw["lateral"]:
        if r.get("user"):
            assets.add(r["user"])
    findings.append({
        "title":          "Potential Lateral Movement Detected",
        "severity":       "HIGH",
        "description":    (
            f"{len(raw['lateral'])} user account(s) found active on multiple devices "
            "simultaneously, a pattern consistent with credential theft and lateral movement."
        ),
        "indicators":     lat_indicators,
        "recommendation": "Reset credentials for flagged accounts and audit logon events across devices.",
        "mitre":          "T1021 - Remote Services",
    })
    recs.append("Reset credentials for all users flagged as active on multiple devices.")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/templating_engine.py#L1112-L1132"><code>templating_engine.py</code> · lines 1112–1132</a></div>

| Finding | Severity | ATT&CK |
| --- | --- | --- |
| Suspicious process execution | Critical above 3 matches, else High | T1059 |
| Non-standard outbound ports | High | T1071 |
| Suspicious script or executable files | High | T1204 |
| User on multiple devices | High | T1021 |
| Privileged account activity | Medium | T1078 |

## Risk score

```python
# ── Risk score ────────────────────────────────────────────────────────────
critical_c = sum(1 for f in findings if f.get("severity") == "CRITICAL")
high_c     = sum(1 for f in findings if f.get("severity") == "HIGH")
score = min(100, critical_c * 35 + high_c * 20 + len(findings) * 5)
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/templating_engine.py#L1201-L1204"><code>templating_engine.py</code> · lines 1201–1204</a></div>

## Scoped reports say so

```python
if devices or os:
    scope_bits = []
    if devices:
        scope_bits.append(f"devices {', '.join(devices)}")
    if os:
        scope_bits.append(f"OS = {os}")
    scope_note = (
        f"SCOPE: this report is confined to the analyst's active investigation "
        f"view ({' / '.join(scope_bits)}) — it does not cover the full graph. "
    )
else:
    scope_note = "SCOPE: full-graph sweep — no investigation filter was active. "
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/templating_engine.py#L1165-L1176"><code>templating_engine.py</code> · lines 1165–1176</a></div>

## Safe download

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L1478-L1492"><code>callbackWrapper.py</code> · lines 1478–1492</a></div>

## Reading a report critically

- Findings are heuristics over the current graph and require analyst validation; the generated summary states this.
- A port outside the allow-list is unusual, not proven malicious.
- Files and processes are attributed to users through shared devices.
- The ATT&CK tactic column is filled with `Execution` for every entry.
