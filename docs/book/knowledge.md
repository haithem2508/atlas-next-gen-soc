# Knowledge retrieval

Atlas stores document chunks and embeddings in Qdrant. Knowledge Control provides a browser interface for ingesting Markdown and inspecting collections. The analyst API exposes separate knowledge collection and ingestion routes. The PDF utilities extract and chunk PDFs before passing text through the embedding pipeline.

The web ingestion path uses all-mpnet-base-v2 with 768-dimensional vectors. A collection must use compatible dimensions and an embedding model compatible with retrieval. An analyst session can restrict queries to named collections. Useful operational checks are collection existence, point count, and retrieval quality for a known passage.

Keep source documents and populated databases private when they contain internal policies, incident notes, or original telemetry.
