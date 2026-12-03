from pathlib import Path
from typing import List, Dict, Optional
from pdf_chunking.pdf_processor import PDFProcessor
from pdf_chunking.qdrant_manager import QdrantManager


class PDFEmbedder:
    """High-level interface for PDF processing and embedding"""
    
    def __init__(self, 
                 chunk_size: int = 500,
                 overlap: int = 50,
                 qdrant_host: str = "localhost",
                 qdrant_port: int = 6333):
        
        self.pdf_processor = PDFProcessor(chunk_size=chunk_size, overlap=overlap)
        self.qdrant_manager = QdrantManager(host=qdrant_host, port=qdrant_port)
    
    def process_and_embed(self, pdf_path: str, use_cache: bool = True) -> int:
        """Process PDF and embed to Qdrant"""
        
        if use_cache:
            cached_data = self.qdrant_manager.load_from_cache(pdf_path)
            if cached_data:
                chunks_data = cached_data['chunks']
                embeddings = cached_data['embeddings']
                print(f"✅ Using cached embeddings ({len(chunks_data)} chunks)")
                
                return self.qdrant_manager.upload_to_qdrant(chunks_data, embeddings)
        
        print(f"🔄 Processing PDF with context-aware chunking...")
        chunks = self.pdf_processor.process(pdf_path)
        
        chunks_data = [
            {
                'text': chunk.text,
                'chunk_index': chunk.chunk_index,
                'page_num': chunk.page_num,
                'context_type': chunk.context_type,
                'source_header': chunk.source_header,
                'source_subheader': chunk.source_subheader,
                'pdf_path': pdf_path
            }
            for chunk in chunks
        ]
        
        texts = [chunk.text for chunk in chunks]
        embeddings = self.qdrant_manager.embed_chunks(texts)
        
        if use_cache:
            self.qdrant_manager.save_to_cache(pdf_path, chunks_data, embeddings)
        
        return self.qdrant_manager.upload_to_qdrant(chunks_data, embeddings)
    
    def search(self, query: str, top_k: int = 5):
        """Search for similar chunks"""
        return self.qdrant_manager.search(query, top_k=top_k)
    
    def get_info(self):
        """Get collection info"""
        return self.qdrant_manager.get_collection_info()


def embed_pdf(pdf_path: str, use_cache: bool = True) -> int:
    """Embed a PDF to Qdrant"""
    embedder = PDFEmbedder()
    return embedder.process_and_embed(pdf_path, use_cache=use_cache)


def search_knowledge_base(query: str, top_k: int = 5):
    """Search the knowledge base"""
    embedder = PDFEmbedder()
    return embedder.search(query, top_k=top_k)