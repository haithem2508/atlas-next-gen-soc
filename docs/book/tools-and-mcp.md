# Tools and MCP

The analyst API builds its tool inventory in `services/analyst/callbackWrapper.py`. LangChain binds typed Python tools to the model. Tool selection can vary with the prompt and the requested knowledge collections.

| Family | Purpose |
| --- | --- |
| Graph search and traversal | Locate entities, inspect relationships, and extract relevant paths |
| Telemetry investigation | Inspect devices, users, process ancestry, files, and connections |
| Knowledge retrieval | Query Qdrant for relevant collection content |
| Reporting | Generate PDF investigation reports |
| Case and response integrations | Connect to configured TheHive, Shuffle, firewall, and reputation services |
| Static analysis | Inspect binary metadata and request optional deeper analysis |

### MCP in this checkout

The project has been described as using MCP. The checked-out source exposes the tool layer through LangChain and the analyst API. The tracked tree contains no MCP server entry point, MCP client configuration, or declared MCP transport. Consequently, this book cannot give a verified MCP launch command, endpoint, or tool list over the protocol. If the MCP service lives in a different branch or deployment repository, its source or manifest is needed to document that interface accurately.
