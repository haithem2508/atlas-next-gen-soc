# Design decisions and trade-offs

Each decision below is visible in the code. The rationale explains what it buys; the cost is what a reviewer should keep in mind.

## A graph, not a document index

**Decision.** Materialize devices, users, processes, files and connections as Neo4j nodes.
**Buys.** "What else did this process touch?" is a traversal. Paths are explainable evidence.
**Costs.** Identity has to be chosen at write time, and merging collapses repeated observations: the graph says *that* a connection existed, not how many times.

## Staged workers behind queues

**Decision.** Split ingestion into routing, node creation, lifecycle, linking and snapshotting, each its own process and queue.
**Buys.** A slow stage builds visible backlog instead of stalling everything. Each stage can be read, restarted and debugged alone.
**Costs.** Nodes can exist briefly before their edges. Message shape becomes a [contract between files](queue-contracts.md) that nothing enforces yet.

## Link by database ID, with attribute matching as a fallback

**Decision.** c2 forwards the Neo4j element IDs it just resolved. c4 links those exact nodes, and uses property matching only where an ID is not available.
**Buys.** A common process name cannot attach a connection to the wrong process.
**Costs.** Messages carry database-specific identifiers.

## At-least-once delivery with idempotent writes

**Decision.** Acknowledge after work succeeds, requeue on exception, write with `MERGE`.
**Buys.** A crash does not silently lose an event.
**Costs.** A permanently malformed message loops; there is no dead-letter queue yet.

## The model learns only through tools

**Decision.** The system prompt requires claims to be grounded in tool output, and the stream exposes each call.
**Buys.** Answers can be audited against rows.
**Costs.** An answer is only as good as the tool coverage. A fact in the graph that no tool queries is invisible to the analyst.

## Typed query tools, not free-form Cypher generation

**Decision.** 24 named investigations with argument schemas, instead of asking a model to write Cypher.
**Buys.** Predictable queries that a small local model can select reliably.
**Costs.** Queries must be maintained alongside the schema, and can drift from it without a shared definition ([roadmap](limitations.md)).

## Provider fallback ending in a local model

**Decision.** An ordered model chain whose last entry is free and local.
**Buys.** No credentials, an exhausted budget or a failed initialization still leaves a working analyst.
**Costs.** Answer quality can change between turns; record which model produced a result.

## Static analysis as its own service

**Decision.** Run binary triage and Ghidra in a separate process with a single-worker job queue.
**Buys.** Memory-hungry decompilation cannot block chat, and the hostile-input surface stays small.
**Costs.** Job state is in memory, so queued jobs are lost on restart. Finished results survive in the cache.

## Pre-built workflow blocks

**Decision.** For SOAR automation the model selects named blocks; Python assembles the workflow.
**Buys.** App names, actions and parameter shapes are fixed in reviewed code.
**Costs.** New scenarios need a new block, or the raw-YAML path.
