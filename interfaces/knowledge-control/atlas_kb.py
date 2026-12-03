"""
Atlas Knowledge Base Ingestion
Single-file FastAPI app — reuses cached sentence transformer, drag & drop markdown UI
"""

import os

import re
import uuid
from datetime import datetime
from typing import Optional
from pathlib import Path

from qdrant_client import QdrantClient
from qdrant_client.models import Distance, VectorParams, PointStruct
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from sentence_transformers import SentenceTransformer

# ─────────────────────────────────────────────────────────────────────────────
embedder = SentenceTransformer(
    "all-mpnet-base-v2",
    cache_folder=os.getenv("SENTENCE_TRANSFORMERS_HOME"),
    device="cpu",
)

qdrant_client = QdrantClient(url=os.getenv("QDRANT_URL", "http://localhost:6333"))
app = FastAPI(title="Atlas Knowledge Base")

# ─────────────────────────────────────────────────────────────────────────────
# Models
# ─────────────────────────────────────────────────────────────────────────────

class UploadRequest(BaseModel):
    collection_name: str
    markdown_text: str
    source_type: Optional[str] = "playbook"

# ─────────────────────────────────────────────────────────────────────────────
# Chunker
# ─────────────────────────────────────────────────────────────────────────────

SEVERITY_KEYWORDS = {
    "critical": ["ransomware", "rce", "remote code execution", "zero-day", "0day", "data exfiltration", "critical"],
    "high":     ["lateral movement", "privilege escalation", "persistence", "c2", "command and control", "high"],
    "medium":   ["phishing", "brute force", "suspicious", "anomaly", "medium"],
    "low":      ["informational", "low", "recon", "scan"],
}

SOC_KEYWORDS = [
    "mitre", "att&ck", "ioc", "ttps", "siem", "edr", "xdr", "ids", "ips",
    "malware", "ransomware", "phishing", "lateral movement", "persistence",
    "exfiltration", "c2", "lolbin", "powershell", "wmi", "registry",
    "privilege escalation", "credential dumping", "discovery", "execution",
    "defense evasion", "initial access", "impact", "collection",
]

def detect_severity(text: str) -> str:
    text_lower = text.lower()
    for level in ["critical", "high", "medium", "low"]:
        for keyword in SEVERITY_KEYWORDS[level]:
            if keyword in text_lower:
                return level
    return "informational"

def extract_tags(text: str) -> list[str]:
    text_lower = text.lower()
    found = [kw for kw in SOC_KEYWORDS if kw in text_lower]
    mitre_ids = re.findall(r'\bT\d{4}(?:\.\d{3})?\b', text)
    return list(set(found + mitre_ids))[:15]

def chunk_markdown(markdown: str, collection_name: str, source_type: str) -> list[dict]:
    lines = markdown.split("\n")
    h1 = h2 = h3 = ""
    chunks = []
    current_lines = []
    current_level = 0

    def flush_chunk():
        text_block = "\n".join(current_lines).strip()
        if not text_block:
            return
        context_header = "\n".join(filter(None, [
            f"# {h1}" if h1 else "",
            f"## {h2}" if h2 and current_level > 1 else "",
            f"### {h3}" if h3 and current_level > 2 else "",
        ]))
        full_text = f"{context_header}\n\n{text_block}".strip()
        chunks.append({
            "text":            full_text,
            "document_title":  h1 or "Untitled",
            "section":         h2 or "",
            "subsection":      h3 or "",
            "collection_name": collection_name,
            "source_type":     source_type,
            "severity":        detect_severity(full_text),
            "tags":            extract_tags(full_text),
            "created_at":      datetime.utcnow().isoformat(),
        })

    for line in lines:
        h1_match = re.match(r'^#\s+(.+)', line)
        h2_match = re.match(r'^##\s+(.+)', line)
        h3_match = re.match(r'^###\s+(.+)', line)

        if h1_match:
            flush_chunk(); current_lines = [line]
            h1 = h1_match.group(1).strip(); h2 = h3 = ""; current_level = 1
        elif h2_match:
            flush_chunk(); current_lines = [line]
            h2 = h2_match.group(1).strip(); h3 = ""; current_level = 2
        elif h3_match:
            flush_chunk(); current_lines = [line]
            h3 = h3_match.group(1).strip(); current_level = 3
        else:
            current_lines.append(line)

    flush_chunk()

    for i in range(len(chunks) - 1):
        overlap = "\n".join(l for l in chunks[i+1]["text"].split("\n")[:4] if not l.startswith("#"))
        if overlap:
            chunks[i]["text"] += f"\n\n[continues...]\n{overlap}"

    return chunks

# ─────────────────────────────────────────────────────────────────────────────
# Storage
# ─────────────────────────────────────────────────────────────────────────────

def get_or_create_collection(name: str):
    safe_name = re.sub(r'[^a-zA-Z0-9_-]', '_', name).strip('_') or "default"
    collections = qdrant_client.get_collections().collections
    if safe_name not in [c.name for c in collections]:
        qdrant_client.create_collection(
            collection_name=safe_name,
            vectors_config=VectorParams(size=768, distance=Distance.COSINE)
        )
    return safe_name

def store_chunks(chunks: list[dict], collection_name: str) -> int:
    collection_name = get_or_create_collection(collection_name)
    texts     = [c["text"] for c in chunks]
    ids       = [str(uuid.uuid4()) for _ in chunks]
    metadatas = [{
        "document_title":  c["document_title"],
        "section":         c["section"],
        "subsection":      c["subsection"],
        "collection_name": c["collection_name"],
        "source_type":     c["source_type"],
        "severity":        c["severity"],
        "tags":            ", ".join(c["tags"]),
        "created_at":      c["created_at"],
    } for c in chunks]

    embeddings = embedder.encode(texts, show_progress_bar=False).tolist()

    points = [
        PointStruct(
            id=str(uuid.uuid4()),
            vector=embedding,
            payload={"text": text, **metadata}
        )
        for text, embedding, metadata in zip(texts, embeddings, metadatas)
    ]

    qdrant_client.upsert(collection_name=collection_name, points=points)
    return len(chunks)

# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────

@app.post("/upload")
async def upload_markdown(req: UploadRequest):
    if not req.markdown_text.strip():
        return JSONResponse(status_code=400, content={"detail": "Markdown is empty."})
    if not req.collection_name.strip():
        return JSONResponse(status_code=400, content={"detail": "Collection name required."})

    chunks  = chunk_markdown(req.markdown_text, req.collection_name, req.source_type)
    if not chunks:
        return JSONResponse(status_code=400, content={"detail": "No chunks found. Check Markdown structure."})

    stored = store_chunks(chunks, req.collection_name)
    return {
        "status":         "success",
        "collection":     req.collection_name,
        "chunks_stored":  stored,
        "document_title": chunks[0]["document_title"],
        "severity":       chunks[0]["severity"],
        "tags":           chunks[0]["tags"],
    }

@app.get("/collections")
async def list_collections():
    collections = qdrant_client.get_collections().collections
    result = []
    for collection in collections:
        count = qdrant_client.count(collection_name=collection.name).count
        result.append({"name": collection.name, "count": count})
    return result

@app.get("/collections/{name}/documents")
async def browse_collection(name: str, limit: int = 30):
    """Return recent document titles + metadata from a collection."""
    try:
        results, _ = qdrant_client.scroll(
            collection_name=name,
            limit=limit,
            with_payload=True,
            with_vectors=False,
        )
        seen_titles = {}
        for pt in results:
            p = pt.payload or {}
            title = p.get("document_title", "Untitled")
            if title not in seen_titles:
                seen_titles[title] = {
                    "id":           str(pt.id),
                    "title":        title,
                    "source_type":  p.get("source_type", ""),
                    "severity":     p.get("severity", "informational"),
                    "tags":         p.get("tags", ""),
                    "created_at":   p.get("created_at", ""),
                    "preview":      (p.get("text") or "")[:200],
                }
        docs = sorted(seen_titles.values(), key=lambda d: d["created_at"], reverse=True)
        return docs
    except Exception as e:
        return JSONResponse(status_code=404, content={"detail": str(e)})

@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    return HTMLResponse(content=HTML_UI)

# ─────────────────────────────────────────────────────────────────────────────
# UI
# ─────────────────────────────────────────────────────────────────────────────

HTML_UI = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<meta http-equiv="Cache-Control" content="no-cache,no-store,must-revalidate"/>
<title>Atlas — SOC Rule Engine</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Syne:wght@400;600;700&display=swap" rel="stylesheet"/>
<script src="https://cdnjs.cloudflare.com/ajax/libs/marked/9.1.6/marked.min.js"></script>
<style>
:root{
  --bg:#090b0e;
  --bg2:#0e1117;
  --bg3:#131920;
  --bg4:#1a2230;
  --border:#1c2535;
  --border2:#253045;
  --text:#cdd6e8;
  --text2:#8a9bb8;
  --text3:#4f607a;
  --green:#10b981;
  --green2:#059669;
  --cyan:#22d3ee;
  --cyan2:#0e9dbf;
  --amber:#f59e0b;
  --red:#f43f5e;
  --purple:#a78bfa;
  --mono:'JetBrains Mono',monospace;
  --sans:'Syne',sans-serif;
  --radius:4px;
}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%;overflow:hidden;background:var(--bg);color:var(--text);font-family:var(--mono)}
::-webkit-scrollbar{width:4px;height:4px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--border2);border-radius:2px}

/* ── Header ─────────────────────────────────────────────────────────────── */
.app-header{
  height:52px;display:flex;align-items:center;gap:14px;
  padding:0 24px;border-bottom:1px solid var(--border);
  background:var(--bg2);flex-shrink:0;
}
.header-logo{
  width:32px;height:32px;border:1.5px solid var(--cyan);
  display:flex;align-items:center;justify-content:center;
  font-family:var(--sans);font-weight:700;font-size:11px;color:var(--cyan);
  letter-spacing:.05em;flex-shrink:0;
  box-shadow:0 0 12px rgba(34,211,238,.15);
}
.header-title{font-family:var(--sans);font-size:15px;font-weight:700;color:#fff}
.header-sub{font-size:10px;color:var(--text3);letter-spacing:.12em;text-transform:uppercase;margin-top:1px}
.header-badge{
  margin-left:auto;display:flex;align-items:center;gap:16px;
  font-size:10px;color:var(--text3);font-family:var(--mono);letter-spacing:.06em;text-transform:uppercase;
}
.status-dot{width:5px;height:5px;border-radius:50%;background:var(--green);animation:blink 2s step-end infinite;flex-shrink:0}
@keyframes blink{50%{opacity:0}}
.header-clock{color:var(--text2)}
.header-tag{
  padding:2px 8px;border:1px solid var(--border2);
  font-size:9px;color:var(--text3);letter-spacing:.1em;
}

/* ── Layout ─────────────────────────────────────────────────────────────── */
.app-body{
  display:flex;height:calc(100vh - 52px);overflow:hidden;
}

/* ── Left sidebar ───────────────────────────────────────────────────────── */
.sidebar{
  width:248px;flex-shrink:0;
  display:flex;flex-direction:column;
  border-right:1px solid var(--border);
  background:var(--bg2);overflow:hidden;
}
.sidebar-section{padding:14px 16px 0;flex-shrink:0}
.sidebar-section-title{
  font-size:9px;color:var(--text3);letter-spacing:.14em;text-transform:uppercase;
  display:flex;align-items:center;gap:6px;margin-bottom:10px;
}
.sidebar-section-title::before{
  content:'';display:block;width:2px;height:9px;background:var(--cyan);flex-shrink:0;
}
.btn-new-rule{
  width:100%;padding:9px 12px;background:transparent;
  border:1px solid var(--cyan);color:var(--cyan);
  font-family:var(--mono);font-size:11px;letter-spacing:.08em;
  cursor:pointer;transition:all .15s;
  display:flex;align-items:center;gap:8px;justify-content:center;
  margin-bottom:14px;
}
.btn-new-rule:hover{background:rgba(34,211,238,.08)}
.btn-new-rule svg{flex-shrink:0}

/* template list */
.tpl-list{display:flex;flex-direction:column;gap:4px;margin-bottom:14px}
.tpl-btn{
  padding:7px 10px;background:transparent;border:1px solid var(--border);
  color:var(--text2);font-family:var(--mono);font-size:10px;
  cursor:pointer;transition:all .12s;text-align:left;
  display:flex;align-items:center;gap:8px;
}
.tpl-btn:hover{border-color:var(--border2);color:var(--text);background:var(--bg3)}
.tpl-btn.active{border-color:var(--cyan);color:var(--cyan);background:rgba(34,211,238,.05)}
.tpl-icon{font-size:13px;flex-shrink:0;width:16px;text-align:center}

.sidebar-divider{height:1px;background:var(--border);margin:0 0 0}

/* collection browser */
.coll-browser{flex:1;overflow-y:auto;padding:14px 16px}
.coll-item{
  padding:8px 10px;cursor:pointer;
  border:1px solid transparent;transition:all .12s;margin-bottom:4px;
  display:flex;align-items:center;justify-content:space-between;gap:8px;
}
.coll-item:hover{border-color:var(--border);background:var(--bg3)}
.coll-item.active{border-color:var(--cyan);background:rgba(34,211,238,.04)}
.coll-item-name{font-size:11px;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.coll-item-count{
  font-size:10px;color:var(--cyan);flex-shrink:0;
  background:rgba(34,211,238,.08);padding:1px 6px;
}
.coll-empty{font-size:11px;color:var(--text3);padding:8px 0}

/* ── Editor center ──────────────────────────────────────────────────────── */
.editor-area{
  flex:1;display:flex;flex-direction:column;overflow:hidden;
}

/* mode tabs */
.editor-tabs{
  display:flex;align-items:center;gap:0;
  border-bottom:1px solid var(--border);background:var(--bg2);
  padding:0 16px;height:40px;flex-shrink:0;
}
.editor-tab{
  padding:0 16px;height:100%;display:flex;align-items:center;gap:6px;
  font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--text3);
  cursor:pointer;border-bottom:2px solid transparent;transition:all .12s;
}
.editor-tab:hover{color:var(--text2)}
.editor-tab.active{color:var(--cyan);border-bottom-color:var(--cyan)}
.editor-tab svg{opacity:.6}
.editor-tab.active svg{opacity:1}
.editor-toolbar-right{
  margin-left:auto;display:flex;align-items:center;gap:12px;
  font-size:10px;color:var(--text3);letter-spacing:.04em;
}
.toolbar-stat{color:var(--text2)}
.toolbar-stat span{color:var(--cyan)}
.btn-upload-file{
  padding:3px 10px;border:1px solid var(--border2);background:transparent;
  color:var(--text3);font-family:var(--mono);font-size:10px;
  cursor:pointer;transition:all .12s;display:flex;align-items:center;gap:5px;
}
.btn-upload-file:hover{border-color:var(--cyan);color:var(--cyan)}
#fileInput{display:none}

/* editor views */
.editor-views{flex:1;display:flex;overflow:hidden;position:relative}

.view-write{flex:1;display:flex;flex-direction:column;overflow:hidden}
.rule-editor{
  flex:1;width:100%;background:var(--bg);border:none;outline:none;
  color:var(--text);font-family:var(--mono);font-size:13px;line-height:1.75;
  padding:24px 28px;resize:none;
  caret-color:var(--cyan);
}
.rule-editor::placeholder{color:var(--text3)}
.rule-editor::-webkit-scrollbar{width:4px}

.view-preview{
  flex:1;overflow-y:auto;padding:24px 32px;display:none;
  font-family:var(--mono);font-size:13px;line-height:1.8;
}
.view-split .view-write{flex:1;border-right:1px solid var(--border)}
.view-split .view-preview{flex:1;display:flex;flex-direction:column}

/* preview rendered markdown */
.md-render h1{color:var(--cyan);font-family:var(--sans);font-size:20px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid var(--border)}
.md-render h2{color:#fff;font-family:var(--sans);font-size:15px;margin:20px 0 8px}
.md-render h3{color:var(--amber);font-size:13px;margin:14px 0 6px}
.md-render p{color:var(--text);margin-bottom:10px}
.md-render ul,.md-render ol{padding-left:20px;margin-bottom:10px}
.md-render li{color:var(--text);margin-bottom:4px}
.md-render code{background:var(--bg3);color:var(--amber);padding:2px 6px;font-size:12px}
.md-render pre{background:var(--bg3);border:1px solid var(--border);padding:14px;overflow-x:auto;margin-bottom:12px}
.md-render pre code{background:none;padding:0;color:var(--text)}
.md-render blockquote{border-left:3px solid var(--cyan);padding-left:14px;color:var(--text2);margin-bottom:10px}
.md-render strong{color:#fff}
.md-render hr{border:none;border-top:1px solid var(--border);margin:16px 0}
.preview-placeholder{color:var(--text3);font-size:12px;text-align:center;padding:60px 24px;opacity:.6}

/* drop overlay */
.drop-overlay{
  position:absolute;inset:0;background:rgba(9,11,14,.9);
  display:none;align-items:center;justify-content:center;flex-direction:column;
  gap:12px;border:2px dashed var(--cyan);z-index:10;pointer-events:none;
  font-size:14px;color:var(--cyan);letter-spacing:.08em;
}
.drop-overlay.show{display:flex}
.drop-overlay svg{opacity:.6}

/* browse panel (replaces editor when browsing) */
.browse-panel{
  flex:1;display:none;flex-direction:column;overflow:hidden;
}
.browse-panel.show{display:flex}
.browse-header{
  padding:12px 20px;border-bottom:1px solid var(--border);
  display:flex;align-items:center;gap:12px;flex-shrink:0;background:var(--bg2);
}
.browse-search{
  flex:1;background:var(--bg);border:1px solid var(--border);
  color:var(--text);font-family:var(--mono);font-size:12px;
  padding:6px 10px;outline:none;
}
.browse-search:focus{border-color:var(--cyan)}
.browse-back{
  padding:5px 12px;border:1px solid var(--border2);background:transparent;
  color:var(--text2);font-family:var(--mono);font-size:10px;cursor:pointer;
  transition:all .12s;
}
.browse-back:hover{border-color:var(--cyan);color:var(--cyan)}
.browse-list{flex:1;overflow-y:auto;padding:12px 16px;display:flex;flex-direction:column;gap:6px}
.doc-card{
  border:1px solid var(--border);padding:12px 14px;cursor:pointer;
  transition:all .12s;background:var(--bg2);
}
.doc-card:hover{border-color:var(--border2);background:var(--bg3)}
.doc-card-title{font-size:13px;color:#fff;margin-bottom:4px;font-family:var(--sans)}
.doc-card-meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px}
.doc-card-preview{font-size:11px;color:var(--text3);line-height:1.5;
  overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}
.sev-badge{
  font-size:9px;padding:1px 6px;letter-spacing:.06em;text-transform:uppercase;
  border-width:1px;border-style:solid;
}
.sev-critical{border-color:#f43f5e;color:#f43f5e;background:rgba(244,63,94,.08)}
.sev-high{border-color:#f97316;color:#f97316;background:rgba(249,115,22,.08)}
.sev-medium{border-color:#fbbf24;color:#fbbf24;background:rgba(251,191,36,.08)}
.sev-low{border-color:var(--green);color:var(--green);background:rgba(16,185,129,.08)}
.sev-informational{border-color:var(--text3);color:var(--text3)}
.src-badge{
  font-size:9px;padding:1px 6px;border:1px solid var(--border2);
  color:var(--text2);letter-spacing:.04em;
}
.doc-date{font-size:9px;color:var(--text3);margin-left:auto}

/* ── Right panel (config + ingest) ─────────────────────────────────────── */
.config-panel{
  width:272px;flex-shrink:0;
  display:flex;flex-direction:column;
  border-left:1px solid var(--border);
  background:var(--bg2);overflow-y:auto;
}
.config-section{
  padding:16px;border-bottom:1px solid var(--border);
}
.config-section:last-child{border-bottom:none}
.config-label{
  font-size:9px;color:var(--text3);letter-spacing:.14em;text-transform:uppercase;
  display:block;margin-bottom:8px;
}
.config-input{
  width:100%;background:var(--bg);border:1px solid var(--border);
  color:var(--text);font-family:var(--mono);font-size:12px;
  padding:8px 10px;outline:none;transition:border-color .15s;
}
.config-input:focus{border-color:var(--cyan)}

/* source type cards */
.src-cards{display:flex;flex-direction:column;gap:4px}
.src-card{
  padding:7px 10px;border:1px solid var(--border);cursor:pointer;
  transition:all .12s;display:flex;align-items:center;gap:8px;
  font-size:11px;color:var(--text2);background:transparent;
  font-family:var(--mono);text-align:left;
}
.src-card:hover{border-color:var(--border2);color:var(--text)}
.src-card.active{border-color:var(--cyan);color:var(--cyan);background:rgba(34,211,238,.05)}
.src-card-icon{font-size:14px;width:18px;text-align:center;flex-shrink:0}
.src-card-label{flex:1}
.src-card-desc{font-size:9px;color:var(--text3);margin-top:1px}

/* live metadata */
.meta-grid{display:grid;grid-template-columns:1fr 1fr;gap:6px}
.meta-cell{
  background:var(--bg);border:1px solid var(--border);
  padding:7px 8px;
}
.meta-cell-label{font-size:9px;color:var(--text3);letter-spacing:.06em;text-transform:uppercase;margin-bottom:3px}
.meta-cell-value{font-size:13px;font-weight:600;color:var(--cyan)}
.meta-cell-value.sev-critical{color:#f43f5e}
.meta-cell-value.sev-high{color:#f97316}
.meta-cell-value.sev-medium{color:#fbbf24}
.meta-cell-value.sev-low{color:var(--green)}
.meta-cell-value.sev-informational{color:var(--text2)}

.tags-area{display:flex;flex-wrap:wrap;gap:4px;min-height:24px}
.tag-chip{
  font-size:9px;padding:2px 6px;
  border:1px solid var(--border2);color:var(--text3);letter-spacing:.04em;
}
.tag-chip.mitre{border-color:var(--purple);color:var(--purple)}

/* ingest button */
.ingest-btn{
  width:100%;padding:12px;background:var(--green);border:none;
  color:#000;font-family:var(--mono);font-size:11px;font-weight:600;
  letter-spacing:.1em;text-transform:uppercase;cursor:pointer;
  transition:all .15s;display:flex;align-items:center;justify-content:center;gap:8px;
  position:relative;overflow:hidden;
}
.ingest-btn:hover:not(:disabled){background:var(--green2)}
.ingest-btn:disabled{background:var(--border2);color:var(--text3);cursor:not-allowed}
.ingest-btn.loading{background:var(--border2);color:var(--text2);cursor:not-allowed}
.ingest-btn.loading::after{
  content:'';position:absolute;bottom:0;left:0;height:2px;background:var(--cyan);
  animation:prog 1.5s ease-in-out infinite;
}
@keyframes prog{0%{width:0%;left:0}50%{width:70%;left:15%}100%{width:0%;left:100%}}

/* result */
.result-box{
  padding:10px 12px;border:1px solid;font-size:11px;line-height:1.8;
  display:none;animation:fadein .25s ease;white-space:pre-wrap;
}
.result-box.success{border-color:var(--green);color:var(--green);background:rgba(16,185,129,.04)}
.result-box.error{border-color:var(--red);color:var(--red);background:rgba(244,63,94,.04)}
@keyframes fadein{from{opacity:0;transform:translateY(3px)}to{opacity:1}}
</style>
</head>
<body>

<div class="app-header">
  <div class="header-logo">AT</div>
  <div>
    <div class="header-title">SOC Rule Engine</div>
    <div class="header-sub">Knowledge base — natural language rules for AI investigation</div>
  </div>
  <div class="header-badge">
    <div style="display:flex;align-items:center;gap:6px">
      <div class="status-dot"></div>
      <span>QDRANT ONLINE</span>
    </div>
    <div class="header-tag">MODEL LOADED</div>
    <div class="header-clock" id="clock">—</div>
  </div>
</div>

<div class="app-body">

  <!-- ── Left sidebar: templates + collections ─────────────────────────── -->
  <div class="sidebar">
    <div class="sidebar-section">
      <button class="btn-new-rule" onclick="newRule()">
        <svg width="11" height="11" viewBox="0 0 12 12" fill="currentColor"><path d="M6 1v10M1 6h10"/></svg>
        New Rule
      </button>

      <div class="sidebar-section-title">Templates</div>
      <div class="tpl-list" id="tplList">
        <button class="tpl-btn" onclick="loadTemplate('detection')"><span class="tpl-icon">⚡</span>Detection Rule</button>
        <button class="tpl-btn" onclick="loadTemplate('playbook')"><span class="tpl-icon">📋</span>Investigation Playbook</button>
        <button class="tpl-btn" onclick="loadTemplate('escalation')"><span class="tpl-icon">🔺</span>Escalation Policy</button>
        <button class="tpl-btn" onclick="loadTemplate('ioc')"><span class="tpl-icon">🔍</span>IOC Correlation</button>
        <button class="tpl-btn" onclick="loadTemplate('hunt')"><span class="tpl-icon">🎯</span>Threat Hunt</button>
        <button class="tpl-btn" onclick="loadTemplate('triage')"><span class="tpl-icon">✅</span>Triage Checklist</button>
      </div>
    </div>

    <div class="sidebar-divider"></div>

    <div class="coll-browser">
      <div class="sidebar-section-title" style="margin-bottom:10px">Collections</div>
      <div id="collList"><div class="coll-empty">Loading...</div></div>
    </div>
  </div>

  <!-- ── Center: editor / preview / browse ─────────────────────────────── -->
  <div class="editor-area">

    <!-- Tab bar (shown in edit mode) -->
    <div class="editor-tabs" id="editorTabs">
      <div class="editor-tab active" onclick="setMode('write')" id="tabWrite">
        <svg width="11" height="11" viewBox="0 0 12 12" fill="currentColor"><path d="M2 9.5L9.5 2 10 3.5l-7.5 7.5H2z M8.5 2.5l1 1"/></svg>
        Write
      </div>
      <div class="editor-tab" onclick="setMode('preview')" id="tabPreview">
        <svg width="11" height="11" viewBox="0 0 12 12" fill="currentColor"><path d="M1 6s2-4 5-4 5 4 5 4-2 4-5 4-5-4-5-4z"/><circle cx="6" cy="6" r="1.5"/></svg>
        Preview
      </div>
      <div class="editor-tab" onclick="setMode('split')" id="tabSplit">
        <svg width="11" height="11" viewBox="0 0 12 12" fill="currentColor"><path d="M1 1h10v10H1z M6 1v10"/></svg>
        Split
      </div>
      <div class="editor-toolbar-right">
        <span class="toolbar-stat">Words <span id="statWords">0</span></span>
        <span class="toolbar-stat">Lines <span id="statLines">0</span></span>
        <button class="btn-upload-file" onclick="document.getElementById('fileInput').click()">
          <svg width="10" height="10" viewBox="0 0 12 12" fill="currentColor"><path d="M6 1v7M2 5l4-4 4 4M1 10h10"/></svg>
          Import .md
        </button>
        <input type="file" id="fileInput" accept=".md,.txt" onchange="importFile(this)"/>
      </div>
    </div>

    <!-- Browse header (shown in browse mode) -->
    <div class="browse-header" id="browseHeader" style="display:none">
      <button class="browse-back" onclick="exitBrowse()">← Back to editor</button>
      <input class="browse-search" id="browseSearch" placeholder="Filter rules…" oninput="filterDocs(this.value)">
      <span style="font-size:10px;color:var(--text3)" id="browseTitle">—</span>
    </div>

    <!-- Editor views wrapper -->
    <div class="editor-views" id="editorViews">
      <div class="view-write" id="viewWrite">
        <textarea class="rule-editor" id="ruleEditor"
          placeholder="# Rule Title

## Objective
Describe what this rule detects or enforces in plain language.

## Conditions
- When you observe [behaviour], treat it as [severity]
- Correlate with [other signals] before escalating

## Actions
1. Check if the process parent chain is legitimate
2. Cross-reference the IP against known threat intel
3. …

## Escalation
Escalate to Tier 2 if [condition] within [timeframe]."
          oninput="onEditorInput()"></textarea>
      </div>
      <div class="view-preview" id="viewPreview">
        <div class="md-render" id="mdRender">
          <div class="preview-placeholder">Start writing to see the rendered preview</div>
        </div>
      </div>
      <div class="drop-overlay" id="dropOverlay">
        <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M17 8l-5-5-5 5M12 3v12"/></svg>
        Drop markdown file to load
      </div>
    </div>

    <!-- Browse panel -->
    <div class="browse-panel" id="browsePanel">
      <div class="browse-list" id="browseList"></div>
    </div>

  </div>

  <!-- ── Right panel: config + ingest ──────────────────────────────────── -->
  <div class="config-panel">

    <!-- Collection -->
    <div class="config-section">
      <label class="config-label">Target Collection</label>
      <input class="config-input" id="collInput" placeholder="threat_intel_kb" list="collSuggestions"/>
      <datalist id="collSuggestions"></datalist>
    </div>

    <!-- Source type -->
    <div class="config-section">
      <label class="config-label">Rule Type</label>
      <div class="src-cards" id="srcCards">
        <button class="src-card" onclick="setSrc('detection_rule',this)">
          <span class="src-card-icon">⚡</span>
          <div><div class="src-card-label">Detection Rule</div><div class="src-card-desc">Trigger condition + response</div></div>
        </button>
        <button class="src-card active" onclick="setSrc('playbook',this)">
          <span class="src-card-icon">📋</span>
          <div><div class="src-card-label">Playbook</div><div class="src-card-desc">Step-by-step investigation</div></div>
        </button>
        <button class="src-card" onclick="setSrc('escalation',this)">
          <span class="src-card-icon">🔺</span>
          <div><div class="src-card-label">Escalation Policy</div><div class="src-card-desc">When and how to escalate</div></div>
        </button>
        <button class="src-card" onclick="setSrc('threat_intel',this)">
          <span class="src-card-icon">🔍</span>
          <div><div class="src-card-label">Threat Intel</div><div class="src-card-desc">IOCs, TTPs, threat actors</div></div>
        </button>
        <button class="src-card" onclick="setSrc('policy',this)">
          <span class="src-card-icon">🛡</span>
          <div><div class="src-card-label">Policy / Compliance</div><div class="src-card-desc">Organisational rules</div></div>
        </button>
      </div>
    </div>

    <!-- Live metadata -->
    <div class="config-section">
      <label class="config-label">Live Analysis</label>
      <div class="meta-grid" style="margin-bottom:8px">
        <div class="meta-cell">
          <div class="meta-cell-label">Chunks</div>
          <div class="meta-cell-value" id="metaChunks">—</div>
        </div>
        <div class="meta-cell">
          <div class="meta-cell-label">Severity</div>
          <div class="meta-cell-value" id="metaSev">—</div>
        </div>
      </div>
      <label class="config-label" style="margin-bottom:6px">Detected Tags</label>
      <div class="tags-area" id="tagsArea"></div>
    </div>

    <!-- Ingest -->
    <div class="config-section">
      <button class="ingest-btn" id="ingestBtn" onclick="ingest()" disabled>
        <svg width="12" height="12" viewBox="0 0 12 12" fill="currentColor"><path d="M6 1v7M2 5l4-4 4 4M1 10h10"/></svg>
        Save to Knowledge Base
      </button>
    </div>

    <!-- Result -->
    <div class="config-section" id="resultSection" style="display:none">
      <div class="result-box" id="resultBox"></div>
    </div>

  </div>

</div>

<script>
// ── State ────────────────────────────────────────────────────────────────────
let _mode      = 'write';   // write | preview | split
let _srcType   = 'playbook';
let _browseColl = null;
let _allDocs   = [];

// ── Clock ────────────────────────────────────────────────────────────────────
setInterval(() => {
  document.getElementById('clock').textContent =
    new Date().toISOString().replace('T',' ').slice(0,19)+' UTC';
}, 1000);

// ── Templates ────────────────────────────────────────────────────────────────
const TEMPLATES = {
  detection: `# Detection Rule: [Rule Name]

## Objective
Detect [threat or behavior] when [specific condition is met].

## Trigger Conditions
- Flag as HIGH if a non-standard process spawns a shell (cmd.exe, powershell.exe, bash)
- Flag as CRITICAL if outbound connection follows within 60 seconds of execution
- Treat parent process mismatch as suspicious

## Investigation Steps
1. Verify whether the process binary is signed and from a trusted vendor
2. Check the parent process — does it make sense (e.g., Word spawning PowerShell is suspicious)
3. Look for network connections initiated within the same session
4. Cross-reference source IP with threat intel

## False Positive Conditions
- Automated build pipelines may trigger this — check if agent is a CI runner
- Scheduled tasks with legitimate admin tools

## Escalation
Escalate to Tier 2 immediately if lateral movement indicators are present.
Auto-close after 4 hours if no corroborating evidence found.
`,

  playbook: `# Playbook: [Incident Type]

## Scope
This playbook applies when [describe the alert scenario].

## Triage (First 5 minutes)
1. Identify affected host, user account, and timestamp
2. Determine if alert is isolated or part of a larger pattern
3. Check threat intel for associated IOCs

## Investigation Steps
1. Pull full process tree from the affected endpoint
2. Review parent-child process relationships for anomalies
3. Check for persistence mechanisms (registry run keys, scheduled tasks, services)
4. Analyse network connections — look for C2 beaconing patterns
5. Review authentication logs for the same user in the same window

## Containment
- If confirmed malicious: isolate host immediately via EDR
- Revoke session tokens for the affected user account
- Block identified IOCs at the firewall/proxy

## Evidence Collection
Collect before containment if possible:
- Memory dump of suspicious processes
- Prefetch files from affected host
- Recent browser history and downloads

## Closure Criteria
Close when: host is reimaged OR all IOCs are purged and monitoring confirms clean.
`,

  escalation: `# Escalation Policy: [Policy Name]

## Policy Statement
This policy defines when SOC analysts must escalate incidents to senior staff or management.

## Automatic Escalation Triggers
Always escalate within 15 minutes if any of the following are confirmed:
- Active data exfiltration (sustained outbound transfer > 100MB)
- Ransomware activity (mass file encryption detected)
- Privileged account compromise (Domain Admin or service account)
- Critical infrastructure targeted (OT/ICS systems, domain controllers)

## Severity Thresholds
- **CRITICAL**: Escalate to SOC Lead + CISO immediately. All-hands response.
- **HIGH**: Escalate to Tier 2 within 30 minutes. Senior analyst must review.
- **MEDIUM**: Tier 1 investigates; escalate if unresolved after 2 hours.
- **LOW**: Tier 1 handles; document and close. No escalation required.

## Escalation Path
Tier 1 → Tier 2 → SOC Lead → CISO → Executive Team

## Do NOT Escalate
- Confirmed false positives with clear documentation
- Routine vulnerability scanner noise
- Policy violations already in HR workflow

## Communication
All escalations must include: incident ID, affected assets, timeline, current actions taken.
`,

  ioc: `# IOC Correlation Rule: [Threat Name]

## Overview
This rule defines how to correlate indicators of compromise associated with [threat actor / campaign].

## Indicators of Compromise
- **IP Addresses**: [list known malicious IPs or ranges]
- **Domains**: [known C2 domains — e.g., *.evil-domain.com]
- **File Hashes**: [MD5/SHA256 of known malicious files]
- **User-Agent Strings**: [suspicious UA patterns]
- **Registry Keys**: [persistence locations — e.g., HKCU\\Software\\Run\\malware]

## Correlation Logic
- **High Confidence**: 3+ indicators present in same session → treat as confirmed
- **Medium Confidence**: 2 indicators → investigate within 1 hour
- **Low Confidence**: 1 indicator → log and monitor; auto-close after 24h with no activity

## MITRE ATT&CK Mapping
- Technique: T[XXXX] — [Technique Name]
- Tactic: [Tactic]
- Sub-technique: T[XXXX.XXX] — [Sub-technique if applicable]

## Associated Threat Actor
[Threat actor name / campaign if known]

## Recommended Response
Block IOCs at perimeter. Search for lateral movement from any affected host.
`,

  hunt: `# Threat Hunt: [Hunt Name]

## Hypothesis
Attackers may be [performing action X] by [using method Y] in order to [achieve goal Z].

## Hunt Criteria
Look for the following patterns across all endpoints:
- Processes with [unusual parent / unusual path / unsigned binary]
- Network connections to [non-standard ports / known bad geographies]
- Authentication events from [impossible travel / unusual hours]
- Large volumes of [file access / registry changes / DNS queries]

## Key Signals
- **Parent process anomaly**: Browser or document editor spawning a shell
- **Living-off-the-land binaries**: certutil, regsvr32, mshta, wscript used for download
- **Beaconing pattern**: Regular outbound intervals of [N] seconds to external IPs

## Scope and Timeframe
Focus on: endpoints with [OS type], timeframe: [last 7 days / last 30 days]
Priority machines: domain controllers, file servers, privileged workstations

## Hunt Queries
Search Neo4j for: PROCESS nodes with parent_name matching known LOLBins
Cross-reference: NETWORK_CONNECTION nodes with external IPs in last 24h

## Success Criteria
Hunt is complete when all matching processes have been reviewed and explained.
`,

  triage: `# Triage Checklist: [Alert Type]

## Purpose
Use this checklist to quickly determine whether an alert is a true positive and what action to take.

## Step 1 — Initial Context (< 2 min)
- [ ] What is the alert source? (EDR / SIEM / IDS / manual)
- [ ] Who is the affected user? What is their role?
- [ ] What machine is involved? Is it critical?
- [ ] What time did the alert fire? Is it within business hours?

## Step 2 — Quick Checks (< 5 min)
- [ ] Is the process / binary signed by a trusted vendor?
- [ ] Does the parent process make sense for this context?
- [ ] Has this user or machine triggered similar alerts before?
- [ ] Is the network destination known-good or suspicious?

## Step 3 — Severity Assessment
- **Close as False Positive if**: known legitimate tool, confirmed business justification, no corroborating signals
- **Monitor if**: single indicator, no active malicious behaviour, user has clean history
- **Escalate if**: multiple corroborating signals, privilege escalation, lateral movement, data staging

## Step 4 — Documentation
Always document:
1. What triggered the alert
2. What investigation steps you performed
3. What decision you made and why

## Notes
When in doubt, escalate — it is always better to over-investigate a false positive than to miss a true positive.
`
};

function loadTemplate(name) {
  document.querySelectorAll('.tpl-btn').forEach(b => b.classList.remove('active'));
  event.currentTarget.classList.add('active');
  const editor = document.getElementById('ruleEditor');
  if (editor.value.trim() && !confirm('Replace current content with template?')) return;
  editor.value = TEMPLATES[name] || '';
  setMode('write');
  exitBrowse();
  onEditorInput();
}

function newRule() {
  const editor = document.getElementById('ruleEditor');
  if (editor.value.trim() && !confirm('Clear current content?')) return;
  editor.value = '';
  document.querySelectorAll('.tpl-btn').forEach(b => b.classList.remove('active'));
  setMode('write');
  exitBrowse();
  onEditorInput();
  editor.focus();
}

// ── Mode switching ────────────────────────────────────────────────────────────
function setMode(mode) {
  _mode = mode;
  document.getElementById('tabWrite').classList.toggle('active', mode === 'write');
  document.getElementById('tabPreview').classList.toggle('active', mode === 'preview');
  document.getElementById('tabSplit').classList.toggle('active', mode === 'split');

  const ew   = document.getElementById('viewWrite');
  const ep   = document.getElementById('viewPreview');
  const ev   = document.getElementById('editorViews');

  ev.classList.toggle('view-split', mode === 'split');
  ew.style.display = (mode === 'write' || mode === 'split') ? 'flex' : 'none';
  ep.style.display = (mode === 'preview' || mode === 'split') ? 'block' : 'none';

  if (mode !== 'write') updatePreview();
}

function updatePreview() {
  const md   = document.getElementById('ruleEditor').value;
  const el   = document.getElementById('mdRender');
  if (!md.trim()) {
    el.innerHTML = '<div class="preview-placeholder">Start writing to see the rendered preview</div>';
    return;
  }
  el.innerHTML = marked.parse(md);
}

// ── Editor input handler ──────────────────────────────────────────────────────
function onEditorInput() {
  const md = document.getElementById('ruleEditor').value;
  const lines  = md.split('\n').length;
  const words  = md.trim() ? md.trim().split(/\s+/).length : 0;
  document.getElementById('statWords').textContent = words;
  document.getElementById('statLines').textContent = lines;

  const headers = (md.match(/^#{1,3}\s/gm) || []).length;
  const chunks  = Math.max(1, headers);
  document.getElementById('metaChunks').textContent = chunks;

  const sev = detectSeverity(md);
  const sevEl = document.getElementById('metaSev');
  sevEl.textContent  = sev.toUpperCase();
  sevEl.className    = 'meta-cell-value sev-' + sev;

  const tags = extractTags(md);
  const ta   = document.getElementById('tagsArea');
  ta.innerHTML = tags.length
    ? tags.map(t => `<span class="tag-chip${t.match(/^T\d{4}/) ? ' mitre' : ''}">${t}</span>`).join('')
    : '<span style="font-size:10px;color:var(--text3)">none detected</span>';

  document.getElementById('ingestBtn').disabled = !md.trim();

  if (_mode !== 'write') updatePreview();
}

const SEV_KW = {
  critical: ['ransomware','rce','remote code execution','zero-day','0day','data exfiltration','critical'],
  high:     ['lateral movement','privilege escalation','persistence','c2','command and control','high'],
  medium:   ['phishing','brute force','suspicious','anomaly','medium'],
  low:      ['informational','low','recon','scan'],
};
const SOC_KW = ['mitre','att&ck','ioc','ttps','siem','edr','xdr','ids','ips','malware','ransomware',
  'phishing','lateral movement','persistence','exfiltration','c2','lolbin','powershell','wmi',
  'registry','privilege escalation','credential dumping','discovery','execution','defense evasion',
  'initial access','impact','collection'];

function detectSeverity(text) {
  const t = text.toLowerCase();
  for (const [level, kws] of Object.entries(SEV_KW))
    if (kws.some(k => t.includes(k))) return level;
  return 'informational';
}

function extractTags(text) {
  const t = text.toLowerCase();
  const found = SOC_KW.filter(k => t.includes(k));
  const mitre = [...text.matchAll(/\bT\d{4}(?:\.\d{3})?\b/g)].map(m => m[0]);
  return [...new Set([...found, ...mitre])].slice(0, 12);
}

// ── Source type selection ─────────────────────────────────────────────────────
function setSrc(type, btn) {
  _srcType = type;
  document.querySelectorAll('.src-card').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
}

// ── File import ───────────────────────────────────────────────────────────────
function importFile(input) {
  const f = input.files[0];
  if (!f) return;
  const reader = new FileReader();
  reader.onload = e => {
    document.getElementById('ruleEditor').value = e.target.result;
    const base = f.name.replace(/\.(md|txt)$/i,'').replace(/[^a-zA-Z0-9]/g,'_').toLowerCase();
    if (!document.getElementById('collInput').value) {
      document.getElementById('collInput').value = base;
    }
    setMode('write');
    exitBrowse();
    onEditorInput();
  };
  reader.readAsText(f);
  input.value = '';
}

// ── Drag & drop ────────────────────────────────────────────────────────────────
const editorViews = document.getElementById('editorViews');
editorViews.addEventListener('dragover', e => {
  e.preventDefault();
  document.getElementById('dropOverlay').classList.add('show');
});
editorViews.addEventListener('dragleave', e => {
  if (!editorViews.contains(e.relatedTarget))
    document.getElementById('dropOverlay').classList.remove('show');
});
editorViews.addEventListener('drop', e => {
  e.preventDefault();
  document.getElementById('dropOverlay').classList.remove('show');
  const f = e.dataTransfer.files[0];
  if (!f || !f.name.match(/\.(md|txt)$/i)) return;
  const reader = new FileReader();
  reader.onload = ev => {
    document.getElementById('ruleEditor').value = ev.target.result;
    setMode('write'); exitBrowse(); onEditorInput();
  };
  reader.readAsText(f);
});

// ── Ingest ────────────────────────────────────────────────────────────────────
async function ingest() {
  const md  = document.getElementById('ruleEditor').value.trim();
  const col = document.getElementById('collInput').value.trim() || 'threat_intel_kb';
  const btn = document.getElementById('ingestBtn');
  const rs  = document.getElementById('resultSection');
  const rb  = document.getElementById('resultBox');

  btn.disabled = true;
  btn.classList.add('loading');
  btn.innerHTML = '⠋ &nbsp; Processing...';
  rs.style.display = 'none';

  try {
    const r    = await fetch('/upload', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({collection_name: col, markdown_text: md, source_type: _srcType})
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.detail || 'Upload failed');

    rb.className = 'result-box success';
    rb.textContent =
      `✓ Ingested successfully\n` +
      `Collection  : ${data.collection}\n` +
      `Title       : ${data.document_title}\n` +
      `Chunks      : ${data.chunks_stored}\n` +
      `Severity    : ${(data.severity||'').toUpperCase()}\n` +
      `Tags        : ${(data.tags||[]).slice(0,5).join(', ')||'none'}`;
    rs.style.display = 'block';
    rb.style.display = 'block';
    loadCollections();
  } catch(e) {
    rb.className = 'result-box error';
    rb.textContent = `✗ ${e.message}`;
    rs.style.display = 'block';
    rb.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
    btn.innerHTML = '<svg width="12" height="12" viewBox="0 0 12 12" fill="currentColor"><path d="M6 1v7M2 5l4-4 4 4M1 10h10"/></svg> Save to Knowledge Base';
  }
}

// ── Collections ────────────────────────────────────────────────────────────────
async function loadCollections() {
  const el   = document.getElementById('collList');
  const dl   = document.getElementById('collSuggestions');
  try {
    const cols = await (await fetch('/collections')).json();
    if (!cols.length) { el.innerHTML = '<div class="coll-empty">No collections yet</div>'; return; }
    el.innerHTML = cols.map(c =>
      `<div class="coll-item" onclick="browseColl('${c.name}',this)">
        <span class="coll-item-name">${c.name}</span>
        <span class="coll-item-count">${c.count}</span>
      </div>`
    ).join('');
    dl.innerHTML = cols.map(c => `<option value="${c.name}">`).join('');
  } catch { el.innerHTML = '<div class="coll-empty">Could not load</div>'; }
}

// ── Browse mode ────────────────────────────────────────────────────────────────
async function browseColl(name, itemEl) {
  document.querySelectorAll('.coll-item').forEach(el => el.classList.remove('active'));
  if (itemEl) itemEl.classList.add('active');

  _browseColl = name;
  document.getElementById('editorTabs').style.display   = 'none';
  document.getElementById('editorViews').style.display  = 'none';
  document.getElementById('browseHeader').style.display = 'flex';
  document.getElementById('browsePanel').classList.add('show');
  document.getElementById('browseTitle').textContent = name;
  document.getElementById('browseSearch').value = '';

  const list = document.getElementById('browseList');
  list.innerHTML = '<div style="padding:20px 0;color:var(--text3);font-size:11px">Loading…</div>';

  try {
    const docs = await (await fetch(`/collections/${encodeURIComponent(name)}/documents`)).json();
    _allDocs = docs;
    renderDocs(docs);
  } catch(e) {
    list.innerHTML = `<div style="color:var(--red);font-size:11px;padding:12px">${e.message}</div>`;
  }
}

function exitBrowse() {
  _browseColl = null;
  document.getElementById('editorTabs').style.display   = 'flex';
  document.getElementById('editorViews').style.display  = 'flex';
  document.getElementById('browseHeader').style.display = 'none';
  document.getElementById('browsePanel').classList.remove('show');
  document.querySelectorAll('.coll-item').forEach(el => el.classList.remove('active'));
}

function filterDocs(q) {
  if (!q.trim()) { renderDocs(_allDocs); return; }
  const ql = q.toLowerCase();
  renderDocs(_allDocs.filter(d =>
    d.title.toLowerCase().includes(ql) ||
    d.tags.toLowerCase().includes(ql) ||
    d.preview.toLowerCase().includes(ql)
  ));
}

function renderDocs(docs) {
  const list = document.getElementById('browseList');
  if (!docs.length) {
    list.innerHTML = '<div style="color:var(--text3);font-size:11px;padding:12px 0">No documents found</div>';
    return;
  }
  list.innerHTML = docs.map(d => {
    const dateStr = d.created_at ? d.created_at.slice(0,10) : '';
    const tags = d.tags ? d.tags.split(',').filter(Boolean).slice(0,4)
      .map(t => `<span class="tag-chip${t.trim().match(/^T\d{4}/)?' mitre':''}">${t.trim()}</span>`).join('')
      : '';
    return `<div class="doc-card" onclick="loadDocIntoEditor(${JSON.stringify(d).replace(/"/g,'&quot;')})">
      <div class="doc-card-title">${d.title}</div>
      <div class="doc-card-meta">
        <span class="sev-badge sev-${d.severity}">${d.severity}</span>
        <span class="src-badge">${d.source_type}</span>
        ${tags}
        <span class="doc-date">${dateStr}</span>
      </div>
      <div class="doc-card-preview">${d.preview.replace(/[<>]/g,'')}</div>
    </div>`;
  }).join('');
}

function loadDocIntoEditor(doc) {
  const editor = document.getElementById('ruleEditor');
  editor.value = doc.preview + '\n\n…';
  exitBrowse();
  setMode('write');
  onEditorInput();
}

loadCollections();
</script>
</body>
</html>"""

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("atlas_kb:app", host="0.0.0.0", port=8001, reload=True)
