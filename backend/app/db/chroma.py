from typing import Any, Dict, List, Optional
import chromadb
from app.config import get_settings
from app.core.pii_masker import mask_pii

_chroma_client: Optional[chromadb.ClientAPI] = None


def _get_collection():
    global _chroma_client
    if _chroma_client is None:
        settings = get_settings()
        _chroma_client = chromadb.PersistentClient(path=settings.CHROMA_DIR)
    return _chroma_client.get_or_create_collection(name="past_incidents")


def index_incident_summary(
    incident_id: str,
    summary_text: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    """
    Index a PII-masked incident summary into ChromaDB for semantic similarity search.
    Only past incident summaries are stored in ChromaDB (never raw logs).
    """
    masked_text, _ = mask_pii(summary_text)
    clean_meta: Dict[str, Any] = {}
    for k, v in (metadata or {}).items():
        if isinstance(v, (str, int, float, bool)):
            clean_meta[k] = v
    collection = _get_collection()
    collection.upsert(
        ids=[incident_id],
        documents=[str(masked_text)],
        metadatas=[clean_meta],
    )


def search_similar_incidents(query_text: str, top_k: int = 3) -> List[Dict[str, Any]]:
    """
    Perform semantic search over past incident summaries stored in ChromaDB.
    """
    collection = _get_collection()
    count = collection.count()
    if count == 0:
        return []

    masked_query, _ = mask_pii(query_text)
    n_results = min(top_k, count)
    results = collection.query(
        query_texts=[str(masked_query)],
        n_results=n_results,
    )

    ids = results.get("ids", [[]])[0]
    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    distances = results.get("distances", [[]])[0]

    matches: List[Dict[str, Any]] = []
    for idx, inc_id in enumerate(ids):
        matches.append(
            {
                "incident_id": inc_id,
                "summary": docs[idx] if idx < len(docs) else "",
                "metadata": metas[idx] if idx < len(metas) else {},
                "distance": round(float(distances[idx]), 4) if idx < len(distances) else None,
            }
        )
    return matches
