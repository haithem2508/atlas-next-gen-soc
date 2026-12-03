# Lab 2: policy retrieval

## 1. Ingest a synthetic passage

```bash
curl -sS http://localhost:5500/kb/ingest -H 'Content-Type: application/json' \
  -d '{"collection_name":"atlas_lab_policy","source_name":"demo-handbook-v1","markdown":"# Outbound connection review\n\nFor this exercise, record the process name, destination address, destination port, and transport before escalating an outbound connection."}'
```

**Verified** chunker output: one chunk, with header `Outbound connection review` and the sentence as its text.

Expect `chunks_ingested: 1`. Use a new collection name for each run, since resubmitting adds points.

## 2. Confirm storage

```bash
curl -sS http://localhost:5500/kb/collections
```

## 3. Ask with the collection pinned

```bash
curl -N http://localhost:5500/api/chat -H 'Content-Type: application/json' \
  -d '{"session_id":"lab2","rag_collections":["atlas_lab_policy"],"prompt":"Use the demo handbook to list the fields required for outbound connection review."}'
```

This prompt contains no knowledge keyword, so without `rag_collections` the retrieval tool would not be offered. Pinning adds it.

## 4. Judge the answer

Expected fields: process name, destination address, destination port, transport. Check that `seek_knowledge` was actually called, and that any fifth "requirement" has a passage behind it.

## 5. Combine with Lab 1

Fill the four fields from the Cypher result. A wrong port points to the graph query; a wrong requirement points to retrieval or synthesis.
