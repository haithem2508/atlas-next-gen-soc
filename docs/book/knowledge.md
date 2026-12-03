# Knowledge retrieval

Atlas stores document chunks and embeddings in Qdrant. Knowledge Control provides a browser interface for ingesting Markdown and inspecting collections. The analyst API exposes separate knowledge collection and ingestion routes. The PDF utilities extract and chunk PDFs before passing text through the embedding pipeline.

The web ingestion path uses all-mpnet-base-v2 with 768-dimensional vectors. A collection must use compatible dimensions and an embedding model compatible with retrieval. An analyst session can restrict queries to named collections. Useful operational checks are collection existence, point count, and retrieval quality for a known passage.

Keep source documents and populated databases private when they contain internal policies, incident notes, or original telemetry.

## Two ingestion paths, one retrieval problem

The analyst API's Markdown ingestion path keeps section context, embeds chunks, and stores source and chunk metadata with each vector. Knowledge Control offers separate Markdown upload and browsing routes. The PDF path starts with `PDFProcessor`, which extracts document text and structure, then lets `PDFEmbedder` coordinate chunk metadata, embeddings and upload through `QdrantManager`.

| Artifact | Context useful during review |
| --- | --- |
| Markdown chunk | Source name, section header, chunk index |
| PDF chunk | Source path, page number, section context |
| Retrieval result | Collection selected for the turn and the returned passage |

### Combine policy with telemetry

For a question such as “Which local policy applies to this connection?”, first establish what happened with Neo4j. Then retrieve the policy passage from the intended Qdrant collection. Report the observed event and policy interpretation separately so the reviewer can check each against its source.

If the retrieval result is empty, confirm that the collection exists and contains points, then test retrieval with an exact phrase from a known passage. Similarity search helps locate relevant context. It cannot establish that a policy is current or that it applies to an event without further review.
