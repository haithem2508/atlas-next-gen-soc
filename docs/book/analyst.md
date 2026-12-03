# Analyst API and CLI

The FastAPI service binds tools to the selected model, sends the current conversation to that model, runs requested tools, and passes their results back before synthesizing the answer. The model registry and cost ledger influence provider selection. Ollama provides the local model path, and Bedrock requires a configured AWS environment.

```bash
curl -N http://localhost:5500/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"Which process connected to 198.51.100.24?","session_id":"demo","stream":true}'
```

A streaming turn can emit `stage`, `tool_call`, `tool_result`, `token`, `response`, `report`, `deploy`, `error`, and `done` events. Clients can use `tool_result` to display activity and `response` for the final response. Set `stream` to false to request the JSON form. Check the generated OpenAPI schema for request fields and routes.

Sessions are tracked by `session_id`. The API also accepts graph scope and knowledge collection selections. Keep a demonstration scoped to synthetic telemetry and inspect the tool results when validating the answer.

## Inside a streaming turn

![Streaming lifecycle from HTTP request to scoped tools, concurrent execution, evidence feedback, and final response](diagrams/analyst-streaming.svg)

| Phase | Code path | What the client observes |
| --- | --- | --- |
| Prepare | `chat`, `run_agent`, `_select_llm` and `_scope_tools` | The request identifies the session and may specify collection and graph context |
| Ask the model | The selected model receives session history with tools bound | A reasoning stage event |
| Collect evidence | Parse requested calls, execute the batch concurrently, append results linked by tool call ID | Tool call events followed by result summaries in request order |
| Repeat or finish | The model receives updated history and either requests more evidence or produces a response | Additional rounds, then synthesis and response events |
| Close the stream | Persist session history in the finalization path | A terminal `done` event, which can also follow an error |

The server emits final answer text in word-sized chunks after receiving the model response. These SSE chunks are presentation units. They do not measure the model provider's token generation rate. Tool calls within a batch run concurrently, and result events are emitted after the batch returns. A slow tool can therefore delay the whole batch from the client's perspective.

### Read the wire format

The stream uses an event name and JSON data per SSE message. Here is an illustrative fragment:

```text
event: tool_result
data: {"name":"get_network_connections","summary":"<graph result summary>"}

event: response
data: {"text":"<final analyst response>"}

event: done
data: {}
```

Use the tool result as a trace and the final response as the answer. Result summaries are bounded, and older evidence can be compacted within the model history. When evaluating an investigation, retain the direct query result separately if exact properties or counts matter.

### Context and model selection

`graph_scope` can describe visible devices, operating systems, and other graph context for the current turn. `rag_collections` constrains the knowledge retrieval choices offered in that turn. Prompt-driven tool selection and graph context guide relevance. They should not be treated as an authorization boundary.

The model registry defines candidate providers. The streaming loop keeps a bounded number of tool rounds and tracks usage. The local model path allows a demonstration without cloud model credentials. To debug a response, confirm the chosen provider first, inspect the tool calls next, then compare the resulting claim with Neo4j or the knowledge collection.

## Streaming and JSON callers

Both modes accept a prompt, session ID and graph scope. In the streaming path, the HTTP handler returns a StreamingResponse and the async generator executes the turn. A requested collection list reaches that generator, which can replace the knowledge tool with a collection-scoped version. Use this path for the collection-scoping lab.

The JSON path has its own loop. It calls the model synchronously, executes the requested tools in sequence and returns an object with response text, session ID, a tool-call log, deployment information and a timestamp. Its implementation binds the prompt-scoped tools directly. Setting `stream` to false can therefore affect tool execution and retrieval behavior as well as the shape of the HTTP response.

## Provider decisions and cost accounting

Model selection reads the model registry and checks whether Bedrock is eligible under the local budget ledger and available credentials. A registry candidate describes the provider and model used to construct the chat client. Once a model responds, the ledger reads its usage metadata and applies the input and output prices configured for that candidate.

The ledger accumulates estimated spend and call counts. Thresholds can generate warnings, exclude Bedrock from selection, or persist a disabled state. A short-term spend spike has its own guard. In deployments with the optional IAM settings and permission, the final guard can also attempt a cloud-side policy detachment. The local ledger derives its estimates from registry prices and reported usage; use the provider's billing records for actual charges. [Model registry](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/model_registry.py) · [Cost ledger](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/cost_guard.py)
