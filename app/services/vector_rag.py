import hashlib
import math
from pathlib import Path

from sqlalchemy import select

from app.config import local_path
from app.db import SessionLocal
from app.models import DocumentChunkRecord, DocumentRecord


def _local_embedding(text: str, dimensions: int = 128) -> list[float]:
    vector = [0.0] * dimensions
    for token in text.casefold().split():
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        index = int.from_bytes(digest[:2], "big") % dimensions
        sign = 1.0 if digest[2] % 2 else -1.0
        vector[index] += sign
    magnitude = math.sqrt(sum(value * value for value in vector))
    return [value / magnitude for value in vector] if magnitude else vector


# Where the local vector index lives; tests point this at a temporary folder.
CHROMA_PATH = Path.cwd() / local_path("fraudshield-chroma")


def _get_collection():
    try:
        import chromadb
    except ImportError:
        return None
    data_path = Path(CHROMA_PATH)
    data_path.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(data_path))
    # Indexes built before the rename used the old collection name; rename it once.
    names = {getattr(item, "name", item) for item in client.list_collections()}
    if "fraudshield_documents" not in names and "paperpilot_documents" in names:
        client.get_collection("paperpilot_documents").modify(name="fraudshield_documents")
    return client.get_or_create_collection(
        name="fraudshield_documents",
        metadata={"hnsw:space": "cosine"},
    )


def index_document_chunks(document_id: int) -> int:
    collection = _get_collection()
    if collection is None:
        return 0
    with SessionLocal() as session:
        rows = session.execute(
            select(
                DocumentChunkRecord.id,
                DocumentChunkRecord.content,
                DocumentChunkRecord.page_number,
                DocumentRecord.filename,
            )
            .join(
                DocumentRecord,
                DocumentChunkRecord.document_id == DocumentRecord.id,
            )
            .where(DocumentChunkRecord.document_id == document_id)
        ).all()
    if not rows:
        return 0
    ids = [f"chunk-{row.id}" for row in rows]
    collection.upsert(
        ids=ids,
        embeddings=[_local_embedding(row.content) for row in rows],
        documents=[row.content for row in rows],
        metadatas=[
            {
                "document_id": document_id,
                "filename": row.filename,
                "page": row.page_number or 0,
            }
            for row in rows
        ],
    )
    return len(rows)


def search_vector_chunks(query: str, limit: int = 5) -> list[dict]:
    collection = _get_collection()
    if collection is None:
        return []
    result = collection.query(
        query_embeddings=[_local_embedding(query)],
        n_results=max(1, min(limit, 10)),
        include=["documents", "metadatas", "distances"],
    )
    hits: list[dict] = []
    ids = result.get("ids", [[]])[0]
    # The index can hold passages of deleted documents; keep only live ones.
    chunk_numbers = [int(chunk_id.split("-", 1)[1]) for chunk_id in ids if chunk_id.startswith("chunk-")]
    with SessionLocal() as session:
        live = {
            row.id: (row.document_id, row.content)
            for row in session.execute(
                select(DocumentChunkRecord.id, DocumentChunkRecord.document_id, DocumentChunkRecord.content)
                .where(DocumentChunkRecord.id.in_(chunk_numbers))
            )
        } if chunk_numbers else {}
    documents = result.get("documents", [[]])[0]
    metadatas = result.get("metadatas", [[]])[0]
    distances = result.get("distances", [[]])[0]
    for chunk_id, content, metadata, distance in zip(
        ids,
        documents,
        metadatas,
        distances,
    ):
        number = int(chunk_id.split("-", 1)[1]) if chunk_id.startswith("chunk-") else None
        if live.get(number) != (metadata.get("document_id"), content):
            continue
        hits.append(
            {
                "chunk_id": chunk_id,
                "content": content,
                "filename": metadata.get("filename", "Unknown"),
                "page": metadata.get("page") or None,
                "document_id": metadata.get("document_id"),
                "score": 1.0 - float(distance),
            }
        )
    return hits
