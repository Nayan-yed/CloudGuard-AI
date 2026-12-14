"""One-time idempotent ingestion of knowledge/*.md into Qdrant Cloud.

Embeds official AWS guidance notes using FastEmbed (BAAI/bge-small-en-v1.5,
384 dimensions, cosine distance) and upserts them into the configured Qdrant
collection. Never prints secret values from .env.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from dotenv import load_dotenv
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.retrieval.knowledge import load_knowledge_documents
from app.retrieval.retriever import (
    EMBEDDING_DIMENSION,
    EMBEDDING_MODEL_NAME,
    embed_texts,
)


def main() -> int:
    load_dotenv(REPO_ROOT / ".env")

    qdrant_url = os.environ.get("QDRANT_URL", "").strip()
    qdrant_api_key = os.environ.get("QDRANT_API_KEY", "").strip()
    collection_name = os.environ.get("QDRANT_COLLECTION", "cloudguard_aws_guidance").strip()
    timeout = float(os.environ.get("QDRANT_TIMEOUT_SECONDS", "15"))

    if not qdrant_url or not qdrant_api_key:
        print("ERROR: QDRANT_URL and QDRANT_API_KEY must be set in .env.", file=sys.stderr)
        return 1

    docs = load_knowledge_documents(REPO_ROOT / "knowledge")
    if not docs:
        print("ERROR: No markdown documents found in knowledge/.", file=sys.stderr)
        return 1

    print(f"Loaded {len(docs)} AWS guidance documents from knowledge/.")
    print(f"Generating {EMBEDDING_DIMENSION}-dim embeddings with FastEmbed ({EMBEDDING_MODEL_NAME})...")
    vectors = embed_texts([doc.to_embedding_text() for doc in docs])

    client = QdrantClient(url=qdrant_url, api_key=qdrant_api_key, timeout=timeout)

    if client.collection_exists(collection_name):
        client.delete_collection(collection_name)

    client.create_collection(
        collection_name=collection_name,
        vectors_config=VectorParams(
            size=EMBEDDING_DIMENSION,
            distance=Distance.COSINE,
        ),
    )

    points = [
        PointStruct(
            id=str(uuid5(NAMESPACE_URL, doc.source_id)),
            vector=vec,
            payload={
                "source_id": doc.source_id,
                "title": doc.title,
                "url": doc.url,
                "accessed_date": doc.accessed_date,
                "resource_types": doc.resource_types,
                "categories": doc.categories,
                "content": doc.content,
            },
        )
        for doc, vec in zip(docs, vectors, strict=True)
    ]

    client.upsert(collection_name=collection_name, points=points, wait=True)
    count_resp = client.count(collection_name=collection_name, exact=True)
    print(f"Ingestion complete: collection='{collection_name}', points={count_resp.count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
