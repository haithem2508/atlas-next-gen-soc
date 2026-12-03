from sentence_transformers import SentenceTransformer
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, VectorParams, PointStruct
import uuid
import json
from pathlib import Path
import hashlib
from typing import List, Dict, Optional
from dataclasses import dataclass


@dataclass
class SearchResult:
    """Data class for search results"""
    text: str
    score: float
    page_num: int
    context_type: str
    source_header: str
    source_subheader: str
    pdf_path: str
    chunk_index: int


class QdrantManager:
    """Manage Qdrant operations: embedding, uploading, searching"""
    
    def __init__(self, 
                 host: str = "localhost",
                 port: int = 6333,
                 collection_name: str = "pdf_knowledge_base",
                 model_name: str = "all-mpnet-base-v2",
                 cache_dir: Optional[Path] = None):
        
        self.client = QdrantClient(host=host, port=port)
        self.model = SentenceTransformer(model_name)
        self.collection_name = collection_name
        self.model_name = model_name
        self.vector_size = 768  # For all-mpnet-base-v2
        
        # Setup cache directory
        if cache_dir is None:
            cache_dir = Path.home() / ".cache" / "pdf_embeddings"
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
    
    def _get_pdf_hash(self, pdf_path: str) -> str:
        """Generate hash of PDF file"""
        hash_md5 = hashlib.md5()
        with open(pdf_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_md5.update(chunk)
        return hash_md5.hexdigest()
    
    def _get_cache_path(self, pdf_path: str) -> Path:
        """Get cache file path for a PDF"""
        pdf_name = Path(pdf_path).stem
        return self.cache_dir / f"{pdf_name}_cache.json"
    
    def load_from_cache(self, pdf_path: str) -> Optional[Dict]:
        """Load embeddings from cache"""
        cache_path = self._get_cache_path(pdf_path)
        
        if not cache_path.exists():
            return None
        
        try:
            with open(cache_path, 'r') as f:
                cache_data = json.load(f)
            
            # Verify PDF hasn't changed
            current_hash = self._get_pdf_hash(pdf_path)
            if cache_data.get('pdf_hash') != current_hash:
                print("⚠️ PDF has changed, cache invalidated")
                return None
            
            print(f"✅ Loaded from cache: {len(cache_data['chunks'])} chunks")
            return cache_data
        except Exception as e:
            print(f"⚠️ Cache load failed: {e}")
            return None
    
    def save_to_cache(self, pdf_path: str, chunks_data: List[Dict], embeddings) -> None:
        """Save chunks and embeddings to cache"""
        cache_path = self._get_cache_path(pdf_path)
        
        cache_data = {
            'pdf_path': pdf_path,
            'pdf_hash': self._get_pdf_hash(pdf_path),
            'chunks': chunks_data,
            'embeddings': [emb.tolist() for emb in embeddings],
            'model': self.model_name,
            'processor': 'ContextAwareChunker'
        }
        
        try:
            with open(cache_path, 'w') as f:
                json.dump(cache_data, f)
            print(f"💾 Cached to: {cache_path}")
        except Exception as e:
            print(f"⚠️ Cache save failed: {e}")
    
    def create_collection(self) -> None:
        """Create Qdrant collection if not exists"""
        try:
            self.client.get_collection(self.collection_name)
            print(f"✅ Collection '{self.collection_name}' exists")
        except:
            print(f"📝 Creating collection '{self.collection_name}'...")
            self.client.create_collection(
                collection_name=self.collection_name,
                vectors_config=VectorParams(size=self.vector_size, distance=Distance.COSINE),
            )
            print(f"✅ Collection created")
    
    def embed_chunks(self, texts: List[str]) -> List[List[float]]:
        """Generate embeddings for texts"""
        print(f"🧠 Generating embeddings for {len(texts)} chunks...")
        embeddings = self.model.encode(texts, show_progress_bar=True)
        return embeddings
    
    def upload_to_qdrant(self, chunks_data: List[Dict], embeddings) -> int:
        """Upload chunks and embeddings to Qdrant"""
        self.create_collection()
        
        print(f"📤 Uploading {len(chunks_data)} embeddings to Qdrant...")
        points = []
        
        for chunk_data, embedding in zip(chunks_data, embeddings):
            point = PointStruct(
                id=str(uuid.uuid4()),
                vector=embedding.tolist() if hasattr(embedding, 'tolist') else embedding,
                payload={
                    "text": chunk_data['text'],
                    "chunk_index": chunk_data['chunk_index'],
                    "page_num": chunk_data['page_num'],
                    "context_type": chunk_data['context_type'],
                    "source_header": chunk_data['source_header'],
                    "source_subheader": chunk_data['source_subheader'],
                    "pdf_path": chunk_data.get('pdf_path', ''),
                    "model": self.model_name
                }
            )
            points.append(point)
        
        self.client.upsert(collection_name=self.collection_name, points=points)
        print(f"✅ Successfully uploaded {len(chunks_data)} chunks")
        return len(chunks_data)
    
    def search(self, query: str, top_k: int = 5, score_threshold: float = 0.5) -> List[SearchResult]:
        """Search Qdrant for similar chunks"""
        try:
            # Encode query
            query_embedding = self.model.encode(query)
            
            # Search with compatibility for different API versions
            try:
                results = self.client.search(
                    collection_name=self.collection_name,
                    query_vector=query_embedding.tolist(),
                    limit=top_k,
                    score_threshold=score_threshold
                )
            except AttributeError:
                try:
                    results = self.client.search_points(
                        collection_name=self.collection_name,
                        query_vector=query_embedding.tolist(),
                        limit=top_k,
                        score_threshold=score_threshold
                    )
                except AttributeError:
                    results = self.client.query_points(
                        collection_name=self.collection_name,
                        query=query_embedding.tolist(),
                        limit=top_k
                    )
                    results = results.points
            
            # Convert to SearchResult objects
            search_results = []
            for result in results:
                payload = result.payload if hasattr(result, 'payload') else result.get('payload', {})
                score = result.score if hasattr(result, 'score') else result.get('score', 0)
                
                search_results.append(SearchResult(
                    text=payload.get('text', ''),
                    score=score,
                    page_num=payload.get('page_num', 0),
                    context_type=payload.get('context_type', ''),
                    source_header=payload.get('source_header', ''),
                    source_subheader=payload.get('source_subheader', ''),
                    pdf_path=payload.get('pdf_path', ''),
                    chunk_index=payload.get('chunk_index', 0)
                ))
            
            return search_results
        
        except Exception as e:
            print(f"❌ Search error: {e}")
            import traceback
            traceback.print_exc()
            return []
    
    def delete_collection(self) -> None:
        """Delete collection"""
        try:
            self.client.delete_collection(self.collection_name)
            print(f"✅ Deleted collection '{self.collection_name}'")
        except Exception as e:
            print(f"❌ Delete failed: {e}")
    
    def get_collection_info(self) -> Optional[Dict]:
        """Get collection statistics"""
        try:
            collection = self.client.get_collection(self.collection_name)
            return {
                'name': self.collection_name,
                'points_count': collection.points_count,
                'vectors_count': collection.vectors_count
            }
        except Exception as e:
            print(f"❌ Failed to get collection info: {e}")
            return None