# Knowledge retrieval (RAG)

The graph says what happened. The knowledge base says what it means locally: policies, playbooks, threat intelligence.

```mermaid
flowchart LR
  A["POST /kb/ingest<br/>Markdown"] --> CH["chunk"]
  B["Knowledge Control :8001"] --> CH2["chunk + tag"]
  C["PDF"] --> P["PDFProcessor"]
  CH --> E["all-mpnet-base-v2<br/>768-d, cosine"]
  CH2 --> E
  P --> E
  E --> Q[("Qdrant")]
  Q --> R["seek_knowledge<br/>top 6, score ≥ 0.5"]
```

## Three ingestion paths

| Path | Chunking | Payload beyond `text` | Collection |
| --- | --- | --- | --- |
| Analyst API | By heading, split near 900 characters | header, chunk index, source, time | Chosen by caller |
| Knowledge Control | H1–H3 with context prefix and lookahead | title, section, severity, tags, source type | Chosen by user |
| PDF pipeline | Layout-aware, about 500 characters | page, context type, headers | `pdf_knowledge_base` |

All three store the passage under `text` and use the same embedding model, so the analyst can search any of them.

## Heading-aware Markdown chunking

```python
def _chunk_markdown(text: str, max_chunk: int = 900) -> list[dict]:
    """Split markdown into chunks by headers then paragraphs."""
    chunks: list[dict] = []
    header_stack: list[str] = []
    current_lines: list[str] = []

    def _flush(header: str, lines: list[str]):
        body = "\n".join(lines).strip()
        if not body:
            return
        # If chunk is large, split further on paragraph breaks
        if len(body) > max_chunk:
            paragraphs = _re.split(r'\n{2,}', body)
            buffer = ""
            for para in paragraphs:
                para = para.strip()
                if not para:
                    continue
                if len(buffer) + len(para) > max_chunk and buffer:
                    chunks.append({"header": header, "text": buffer.strip()})
                    buffer = para
                else:
                    buffer = (buffer + "\n\n" + para).strip() if buffer else para
            if buffer:
                chunks.append({"header": header, "text": buffer.strip()})
        else:
            chunks.append({"header": header, "text": body})

    for line in text.splitlines():
        hm = _re.match(r'^(#{1,6})\s+(.*)', line)
        if hm:
            _flush(" > ".join(header_stack) if header_stack else "", current_lines)
            current_lines = []
            level = len(hm.group(1))
            title = hm.group(2).strip()
            # Trim header stack to current level
            header_stack = header_stack[:level - 1] + [title]
        else:
            current_lines.append(line)

    _flush(" > ".join(header_stack) if header_stack else "", current_lines)
    return chunks
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L1506-L1547"><code>callbackWrapper.py</code> · lines 1506–1547</a></div>

A header stack gives every chunk its breadcrumb (`Policy > Escalation`), which is embedded with the body so a short paragraph keeps its context.

## Retrieval

```python
def seek_knowledge(collection_name: str, prompt: str) -> str:
    try:
        results = client.query_points(
            collection_name=collection_name,
            query=model.encode(prompt).tolist(),
            limit=6,
            score_threshold=0.5
        ).points

        if not results:
            return f"No relevant information found in collection '{collection_name}'."

        return "\n\n".join(
            f"[{i}] {r.payload.get('text', 'N/A')}"
            for i, r in enumerate(results, 1)
        )

    except UnexpectedResponse as e:
        # Handle Qdrant API errors (404, 400, etc.)
        if "doesn't exist" in str(e) or "404" in str(e):
            return f"Collection '{collection_name}' does not exist in the knowledge base. No cross-reference data available."
        elif "timeout" in str(e).lower():
            return f"Connection timeout to knowledge base. Unable to query collection '{collection_name}'."
        else:
            return f"Knowledge base error: {str(e)}"

    except ConnectionError as e:
        return f"Failed to connect to knowledge base at Qdrant server. Connection error: {str(e)}"

    except ValueError as e:
        return f"Invalid input provided to knowledge search: {str(e)}"

    except Exception as e:
        return f"Unexpected error while querying knowledge base: {type(e).__name__}: {str(e)}"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/llm_tools/RAGSearch.py#L11-L44"><code>RAGSearch.py</code> · lines 11–44</a></div>

Errors come back as readable strings, so the model can say that evidence is unavailable.

## Collection pinning

When a request names collections, Atlas builds a replacement tool at runtime that cannot search anything else.

```python
def _make_knowledge_seeker(collections: list[str]):
    """Return a seek_knowledge tool locked to the given collection(s)."""
    from AtlasTooling.llm_tools.RAGSearch import seek_knowledge as _sk
    from langchain_core.tools import StructuredTool
    from pydantic import BaseModel, Field as PField

    if len(collections) == 1:
        col = collections[0]

        class _Single(BaseModel):
            prompt: str = PField(description="search query optimised with security terms")

        def _search(prompt: str) -> str:
            return _sk(collection_name=col, prompt=prompt)

        return StructuredTool.from_function(
            func=_search,
            name="seek_knowledge",
            description=f"retrieve threat-intel or policy information — searches '{col}' only",
            args_schema=_Single,
        )
    else:
        col_desc = " | ".join(f"'{c}'" for c in collections)

        class _Multi(BaseModel):
            prompt: str = PField(description="search query optimised with security terms")
            collection_name: str = PField(description=f"choose from: {col_desc}")

        def _search_multi(prompt: str, collection_name: str) -> str:
            if collection_name not in collections:
                collection_name = collections[0]
            return _sk(collection_name=collection_name, prompt=prompt)

        return StructuredTool.from_function(
            func=_search_multi,
            name="seek_knowledge",
            description=f"retrieve information from the knowledge base — restricted to: {col_desc}",
            args_schema=_Multi,
        )
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L853-L891"><code>callbackWrapper.py</code> · lines 853–891</a></div>

## Knowledge Control

A single-file FastAPI app with a drag-and-drop Markdown interface. It labels chunks automatically.

```python
def detect_severity(text: str) -> str:
    text_lower = text.lower()
    for level in ["critical", "high", "medium", "low"]:
        for keyword in SEVERITY_KEYWORDS[level]:
            if keyword in text_lower:
                return level
    return "informational"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/interfaces/knowledge-control/atlas_kb.py#L59-L65"><code>atlas_kb.py</code> · lines 59–65</a></div>

```python
def extract_tags(text: str) -> list[str]:
    text_lower = text.lower()
    found = [kw for kw in SOC_KEYWORDS if kw in text_lower]
    mitre_ids = re.findall(r'\bT\d{4}(?:\.\d{3})?\b', text)
    return list(set(found + mitre_ids))[:15]
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/interfaces/knowledge-control/atlas_kb.py#L67-L71"><code>atlas_kb.py</code> · lines 67–71</a></div>

Severity is keyword matching on substrings, a triage hint only.

| Route | Purpose |
| --- | --- |
| `GET /` | Web interface |
| `POST /upload` | Chunk, tag, embed, store |
| `GET /collections` | Names and point counts |
| `GET /collections/{name}/documents` | Browse document titles |

## PDF pipeline

`PDFEmbedder` coordinates `PDFProcessor` (extract, detect structure, chunk) and `QdrantManager` (embed, cache, upload, search).

```python
def detect_header(self, text: str) -> bool:
    """Detect if text is a header (all caps, short)"""
    if len(text) < 50 and text.isupper():
        return True
    return False
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/knowledge-ingestion/pdf_chunking/pdf_processor.py#L25-L29"><code>pdf_processor.py</code> · lines 25–29</a></div>

```python
def load_from_cache(self, pdf_path: str) -> Optional[Dict]:
    """Load embeddings from cache"""
    cache_path = self._get_cache_path(pdf_path)

    if not cache_path.exists():
        return None

    try:
        with open(cache_path, 'r') as f:
            cache_data = json.load(f)

        current_hash = self._get_pdf_hash(pdf_path)
        if cache_data.get('pdf_hash') != current_hash:
            print("⚠️ PDF has changed, cache invalidated")
            return None

        print(f"✅ Loaded from cache: {len(cache_data['chunks'])} chunks")
        return cache_data
    except Exception as e:
        print(f"⚠️ Cache load failed: {e}")
        return None
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/knowledge-ingestion/pdf_chunking/qdrant_manager.py#L59-L79"><code>qdrant_manager.py</code> · lines 59–79</a></div>

Embeddings are cached per PDF and invalidated by content hash.

Run from `services/knowledge-ingestion`:

```python
from pdf_chunking.pdf_embedder import embed_pdf, search_knowledge_base
embed_pdf("handbook.pdf")
search_knowledge_base("outbound connection review")
```

`debug_terminal.py` offers interactive search over the PDF collection. `embedding_chunks/embedding.py` and `data_silo_import/upstearing_qdrant.py` are standalone copies of the processor and manager.

## Limits to know

- The extractor keeps only the **first text span of each layout block**, so multi-line PDF paragraphs are truncated.
- On Qdrant clients without `search()`, the manager falls back to `query_points` without the score threshold.
- Re-ingesting a document adds new points, because IDs are random UUIDs.
