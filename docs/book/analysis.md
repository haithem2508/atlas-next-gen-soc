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

## Understand the analysis job lifecycle

The deep-analysis endpoint accepts a filename inside the indicators directory. The service resolves the sample and computes its SHA-256. The hash then acts as the key for job status and the enriched JSON cache. Two visits to the same file can therefore return the same completed result.

| State or response | Interpretation |
| --- | --- |
| `absent` | Status lookup found neither a cached result nor a known job |
| `queued` | The service submitted work to its executor |
| `running` | The background worker started the headless analysis |
| `done` | The enriched output is available, including a cached result where applicable |
| `error` | The service rejected the sample for this analysis or recorded a processing failure |

For the same hash, the submit handler returns an existing queued or running job. The worker invokes the headless analyzer, reads its raw export, enriches it, and saves the result. A missing completed result yields HTTP 409 from the result loader. Use the status route to distinguish a queued job from a failed one. The decompilation route retrieves function bodies separately so the ordinary result payload can stay smaller. [Job implementation](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/re_api.py)

## Choose a report input

The reporting code offers two ways to assemble evidence. With `generate_threat_report`, the caller supplies a title, summary and optional findings, indicators, timeline or other fields. The strength of such a report depends on the evidence the caller supplies. With `create_soc_report`, Atlas queries Neo4j, derives the report fields and passes them to the PDF builder. The optional device and OS arguments narrow the collection scope.

A reader reviewing a surprising PDF should identify which route produced it. For caller-supplied findings, inspect the supplied facts. For a graph-derived report, repeat the underlying scope and inspect the graph state used for collection. [Report implementation](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/templating_engine.py)
