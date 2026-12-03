# Reports and static analysis

The analyst can create PDF reports and exposes list and download routes for completed artifacts. An SSE report event can notify the caller that an artifact is available.

Static analysis is a separate service. Its basic triage endpoints expose file metadata and indicators. A configured Ghidra installation adds deeper analysis, including decompilation, a memory map, and syscall summaries. The analyst API proxies static-analysis requests under `/re/`.

The service inspects uploaded samples without executing them. Keep binary samples, generated analysis caches, and reports outside Git. An analyst should review tool results before treating an extracted indicator as evidence.
