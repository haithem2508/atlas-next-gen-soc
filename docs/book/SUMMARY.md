# Summary

[Atlas SOC](overview.md)
[Engineering tour](tour.md)

# Architecture

- [System architecture](system-design.md)
- [Design decisions and trade-offs](design-decisions.md)

# Telemetry pipeline

- [Pipeline overview](pipeline.md)
- [RabbitMQ topology and contracts](queue-contracts.md)
- [Event routing and Sysmon parsing](ingestion-models.md)
- [Linux (Wazuh) parsing](linux-parser.md)
- [Node workers: merge and lifecycle](node-workers.md)
- [Relationship worker](relationships.md)
- [Diff-aware snapshots](snapshots.md)
- [Suricata alert pipeline](graph-evidence.md)
- [Neo4j graph model](graph.md)

# AI analyst

- [Analyst service](analyst.md)
- [The agent loop](agent-loop.md)
- [Tool layer](tools-and-mcp.md)
- [Graph tool reference](query-reference.md)
- [Model routing and cost guard](model-routing.md)
- [Sessions and persistence](session-lifecycle.md)
- [Terminal analyst](cli.md)

# Knowledge, analysis and response

- [Knowledge retrieval (RAG)](knowledge.md)
- [Static binary analysis](analysis.md)
- [PDF reporting](reports.md)
- [TheHive, reputation and containment](integration-handoffs.md)
- [Shuffle workflow compiler](shuffle.md)

# Running Atlas

- [Local setup](setup.md)
- [Configuration](configuration.md)
- [HTTP API reference](api-reference.md)
- [Operations and troubleshooting](operations.md)

# Labs and evaluation

- [Lab 1: trace a network connection](investigation.md)
- [Lab 2: policy retrieval](knowledge-lab.md)
- [Evaluating an investigation](review-method.md)

# Reference

- [Known limitations and roadmap](limitations.md)
- [Source map](source-map.md)
