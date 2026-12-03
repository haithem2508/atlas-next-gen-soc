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

## Where to read the tool implementation

| Source in services/analyst | What to inspect |
| --- | --- |
| callbackWrapper.py | The TOOLS registry, prompt-dependent selection, graph context, and stream events |
| AtlasTooling/ReadQueryData.py | Typed inputs and tool descriptions for entity and activity queries |
| AtlasTooling/llm_tools/database_query.py | The Cypher and parameters that back telemetry queries |
| AtlasTooling/llm_tools/RAGSearch.py | Qdrant retrieval used by the knowledge tool |
| AtlasTooling/re_tools.py | Adapters between the analyst and the static-analysis service |
| AtlasTooling/model_registry.py | Provider candidates and model settings |

For example, compare the input model attached to the network connections tool with the Cypher in the data query module. The input schema describes what the model can request. The query decides which rows and properties are returned. Both affect the evidence available for the answer.

A model call with a named tool, typed arguments, and a tool result is evidence of tool use. Establishing MCP support requires separate evidence of a protocol server, its transport, and tool discovery through an MCP client. The deployment screenshot and project overview do not establish those details on their own.
