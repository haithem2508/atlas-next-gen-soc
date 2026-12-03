# Operations and troubleshooting

## Isolate a fault

```mermaid
flowchart TB
  A["no answer or wrong answer"] --> B{"Cypher returns the data?"}
  B -- yes --> C{"was the right tool called?"}
  C -- no --> C1["scoping or model choice"]
  C -- yes --> C2["check the tool's query, then synthesis"]
  B -- no --> D{"nodes present?"}
  D -- "yes, edge missing" --> E["link_queue and c4"]
  D -- no --> F["input queue, c1, c2, parser"]
```

| Symptom | Look at |
| --- | --- |
| Input queue grows | c1 log, broker bindings |
| Messages keep redelivering | The worker traceback: a bad message is requeued forever |
| Queue drains, nothing in graph | Neo4j credentials; helper functions log errors without requeueing |
| Edge-only events produce nothing | c4 log; both process fields present in the event |
| Analyst fails at startup | Dependencies installed ([setup](setup.md)); `/tmp/atlas.log` |
| Stream ends without an answer | `error` event, model availability |
| Retrieval empty | Collection point count, score threshold of 0.5 |
| No new snapshot | Counts unchanged |
| Deep analysis fails | `GHIDRA_HOME`, `JAVA_HOME`, file type |

## Logs

| File | Source |
| --- | --- |
| `/tmp/atlas.log` | Analyst API and CLI |
| `/tmp/atlas_logs/<service>.log` | Each launched process |

## Continuous documentation delivery

The book is built and published by GitHub Actions, with checks that fail the build if expected assets are missing.

```yaml
- name: Build and check documentation
  run: |
    mdbook build --dest-dir _site
    test -s _site/index.html
    grep -q 'reading.css' _site/index.html
    test -s _site/diagrams/telemetry-pipeline.svg
    test -s _site/diagrams/analyst-streaming.svg
    test -s _site/diagrams/network-event.svg
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/.github/workflows/pages.yml#L28-L35"><code>pages.yml</code> · lines 28–35</a></div>

The repository has no automated tests of application code yet; that is on the [roadmap](limitations.md).
