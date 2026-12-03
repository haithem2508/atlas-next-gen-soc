# Reports and static analysis

The analyst can create PDF reports and exposes list and download routes for completed artifacts. An SSE report event can notify the caller that an artifact is available.

Static analysis is a separate service. Its basic triage endpoints expose file metadata and indicators. A configured Ghidra installation adds deeper analysis, including decompilation, a memory map, and syscall summaries. The analyst API proxies static-analysis requests under `/re/`.

The service inspects uploaded samples without executing them. Keep binary samples, generated analysis caches, and reports outside Git. An analyst should review tool results before treating an extracted indicator as evidence.

## From a sample to a report

The analyst-facing API forwards requests to the static-analysis service. Start by identifying the sample through the indicators list, then request triage to establish what is available without deeper analysis. If Ghidra is configured, the analysis route can produce more detailed observations. The status and result routes let the analyst distinguish a pending analysis from one with usable results.

| Interface | Purpose |
| --- | --- |
| GET /re/indicators | List samples visible through the analyst API |
| POST /re/triage | Request file-level triage |
| POST /re/analyze | Request deeper static analysis |
| GET /re/analyze/status | Check progress before asking for results |
| GET /re/analysis/summary | Read the analysis summary |
| GET /re/analysis/memorymap | Inspect the reported memory layout |
| GET /report/list | Locate available PDF artifacts |
| GET /report/download/{filename} | Retrieve a selected report |

A report should record what was observed, where it came from, and what still needs verification. For example, a static indicator can be included as an analysis observation. Correlating that indicator with a device or event in Neo4j is a separate evidentiary step. Use the generated PDF as the handoff and keep the supporting tool results with the investigation.
