# Analyst API and CLI

The FastAPI service binds tools to the selected model, sends the current conversation to that model, runs requested tools, and passes their results back before synthesizing the answer. The model registry and cost ledger influence provider selection. Ollama provides the local model path, and Bedrock requires a configured AWS environment.

```bash
curl -N http://localhost:5500/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"Which process connected to 198.51.100.24?","session_id":"demo","stream":true}'
```

A streaming turn can emit `stage`, `tool_call`, `tool_result`, `token`, `response`, `report`, `deploy`, `error`, and `done` events. Clients can use `tool_result` to display activity and `response` for the final response. Set `stream` to false to request the JSON form. Check the generated OpenAPI schema for request fields and routes.

Sessions are tracked by `session_id`. The API also accepts graph scope and knowledge collection selections. Keep a demonstration scoped to synthetic telemetry and inspect the tool results when validating the answer.
