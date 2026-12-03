
import os
from sentence_transformers import SentenceTransformer
from qdrant_client import QdrantClient
from qdrant_client.http.exceptions import UnexpectedResponse
import json

client = QdrantClient(url=os.getenv("QDRANT_URL", "http://localhost:6333"))
model = SentenceTransformer("all-mpnet-base-v2", cache_folder=os.getenv("SENTENCE_TRANSFORMERS_HOME"), device="cpu")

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