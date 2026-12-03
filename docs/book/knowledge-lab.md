# Lab 2 — Add policy context to a graph finding

In the first lab, Neo4j supplies a process and destination. Here Qdrant supplies a different kind of evidence: a passage explaining how a fictional team records outbound connections. The two sources let you check a model's observations and its interpretation independently.

## 1. Ingest a synthetic passage

Run this against the local analyst API. Use a fresh collection name for each independent run. The API creates UUIDs for uploaded chunks, so resubmitting the same document can add points.

```sh
curl -sS http://localhost:5500/kb/ingest \
  -H 'Content-Type: application/json' \
  -d '{"collection_name":"atlas_lab_policy","source_name":"demo-handbook-v1","markdown":"# Outbound connection review\n\nFor this exercise, record the process name, destination address, destination port, and transport before escalating an outbound connection."}'
```

Look for a successful response containing `collection`, `chunks_ingested`, and `chunk_preview`. The preview lets you check the heading and text that were embedded. Empty Markdown or a malformed collection name produces a client error before the upload proceeds.

## 2. Inspect the storage boundary

The handler creates a cosine collection with 768-dimensional vectors when needed. It combines the header and text for each chunk, encodes that string and writes a point with its source, chunk index, ingestion time and collection name. Verify that the collection appears in the response to `GET /kb/collections`. A collection name confirms discovery. A matching passage in the next step tests retrieval. [Markdown ingestion handler](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py)

## 3. Ask a collection-scoped question

```sh
curl -N http://localhost:5500/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"session_id":"policy-lab","stream":true,"rag_collections":["atlas_lab_policy"],"prompt":"Use the demo handbook to list the fields required for outbound connection review."}'
```

Pinning the collection causes the streaming loop to expose a knowledge seeker scoped to the selected collection. Check whether the model actually requested retrieval, then compare the returned passage and answer. The expected four fields are process name, destination address, destination port and transport.

## 4. Reconcile the evidence

Reuse the Cypher result from Lab 1. Fill the four handbook fields with the observed values. If the model supplies a fifth requirement, ask which passage supports it. If it supplies a different port, inspect the graph query. This distinction helps identify whether an error came from retrieval, telemetry correlation or synthesis.
