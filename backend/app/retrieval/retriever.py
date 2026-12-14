"""AWS guidance retrieval using Qdrant Cloud (FastEmbed BAAI/bge-small-en-v1.5)
with automatic local lexical fallback when Qdrant is unavailable.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.retrieval.knowledge import GuidanceDocument, load_knowledge_documents
from app.schemas.contracts import Finding, ParsedResource

EMBEDDING_MODEL_NAME = "BAAI/bge-small-en-v1.5"
EMBEDDING_DIMENSION = 384
DEFAULT_QDRANT_TIMEOUT_SECONDS = 10.0

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_EMBEDDER_CACHE: Any | None = None


def get_embedder() -> Any:
    """Return a cached FastEmbed TextEmbedding instance for BAAI/bge-small-en-v1.5."""
    global _EMBEDDER_CACHE
    if _EMBEDDER_CACHE is None:
        from fastembed import TextEmbedding

        _EMBEDDER_CACHE = TextEmbedding(model_name=EMBEDDING_MODEL_NAME)
    return _EMBEDDER_CACHE


def embed_texts(texts: list[str]) -> list[list[float]]:
    embedder = get_embedder()
    return [vec.tolist() for vec in embedder.embed(texts)]


@dataclass
class RetrievalResult:
    documents: list[GuidanceDocument] = field(default_factory=list)
    used_qdrant: bool = False
    used_fallback: bool = False
    notice: str | None = None


def _tokenize(text: str) -> set[str]:
    return {tok for tok in _TOKEN_RE.findall(text.lower()) if len(tok) > 1}


def _local_rank(
    docs: list[GuidanceDocument],
    query: str,
    categories: set[str],
    resource_types: set[str],
    top_k: int,
) -> list[GuidanceDocument]:
    query_tokens = _tokenize(query)
    scored: list[tuple[float, GuidanceDocument]] = []

    for doc in docs:
        score = 0.0
        for cat in doc.categories:
            if cat in categories:
                score += 6.0
        for rtype in doc.resource_types:
            if rtype in resource_types:
                score += 4.0

        doc_tokens = _tokenize(
            f"{doc.title} {' '.join(doc.categories)} {' '.join(doc.resource_types)} {doc.content}"
        )
        overlap = len(query_tokens & doc_tokens)
        score += overlap * 0.5
        scored.append((score, doc))

    scored.sort(key=lambda pair: (-pair[0], pair[1].source_id))
    positive = [doc for score, doc in scored if score > 0][:top_k]
    if positive:
        return positive
    return [doc for _, doc in scored[:top_k]]


class GuidanceRetriever:
    """Retrieves top 3-5 official AWS guidance docs from Qdrant with local fallback."""

    def __init__(
        self,
        qdrant_url: str | None = None,
        qdrant_api_key: str | None = None,
        collection_name: str | None = None,
        timeout_seconds: float | None = None,
        knowledge_dir: Path | None = None,
        qdrant_client: Any | None = None,
    ) -> None:
        self.qdrant_url = (
            qdrant_url if qdrant_url is not None else os.environ.get("QDRANT_URL", "")
        ).strip()
        self.qdrant_api_key = (
            qdrant_api_key
            if qdrant_api_key is not None
            else os.environ.get("QDRANT_API_KEY", "")
        ).strip()
        self.collection_name = (
            collection_name
            if collection_name is not None
            else os.environ.get("QDRANT_COLLECTION", "cloudguard_aws_guidance")
        ).strip() or "cloudguard_aws_guidance"

        if timeout_seconds is not None:
            self.timeout_seconds = timeout_seconds
        else:
            raw_timeout = os.environ.get("QDRANT_TIMEOUT_SECONDS", "").strip()
            try:
                self.timeout_seconds = float(raw_timeout) if raw_timeout else DEFAULT_QDRANT_TIMEOUT_SECONDS
            except ValueError:
                self.timeout_seconds = DEFAULT_QDRANT_TIMEOUT_SECONDS

        self.knowledge_dir = knowledge_dir
        self._injected_client = qdrant_client
        self._cached_client: Any | None = None
        self._local_docs = load_knowledge_documents(knowledge_dir)
        self._local_by_id = {d.source_id: d for d in self._local_docs}

    def _get_client(self) -> Any:
        if self._injected_client is not None:
            return self._injected_client
        if self._cached_client is None:
            from qdrant_client import QdrantClient

            self._cached_client = QdrantClient(
                url=self.qdrant_url,
                api_key=self.qdrant_api_key or None,
                timeout=self.timeout_seconds,
                check_compatibility=False,
            )
        return self._cached_client

    def _points_to_docs(self, points: Any) -> list[GuidanceDocument]:
        results: list[GuidanceDocument] = []
        for point in points:
            payload = getattr(point, "payload", None) or {}
            sid = str(payload.get("source_id") or "").strip()
            if not sid:
                continue
            if sid in self._local_by_id:
                results.append(self._local_by_id[sid])
            else:
                results.append(
                    GuidanceDocument(
                        source_id=sid,
                        title=str(payload.get("title") or sid),
                        url=str(payload.get("url") or ""),
                        accessed_date=str(payload.get("accessed_date") or ""),
                        resource_types=list(payload.get("resource_types") or []),
                        categories=list(payload.get("categories") or []),
                        content=str(payload.get("content") or ""),
                    )
                )
        return results

    def _query_qdrant(self, query_text: str, top_k: int) -> list[GuidanceDocument]:
        client = self._get_client()
        vector = embed_texts([query_text])[0]
        response = client.query_points(
            collection_name=self.collection_name,
            query=vector,
            limit=top_k,
            with_payload=True,
        )
        points = getattr(response, "points", response)
        return self._points_to_docs(points)

    def _query_qdrant_batch(
        self,
        query_texts: list[str],
        top_k: int,
    ) -> list[list[GuidanceDocument]]:
        client = self._get_client()
        vectors = embed_texts(query_texts)
        if hasattr(client, "query_batch_points"):
            from qdrant_client.models import QueryRequest

            requests = [
                QueryRequest(query=vec, limit=top_k, with_payload=True)
                for vec in vectors
            ]
            responses = client.query_batch_points(
                collection_name=self.collection_name,
                requests=requests,
            )
            return [
                self._points_to_docs(getattr(resp, "points", resp))
                for resp in responses
            ]

        # Fallback for injected/mock clients that only implement query_points
        batches: list[list[GuidanceDocument]] = []
        for vec in vectors:
            resp = client.query_points(
                collection_name=self.collection_name,
                query=vec,
                limit=top_k,
                with_payload=True,
            )
            batches.append(self._points_to_docs(getattr(resp, "points", resp)))
        return batches

    def retrieve_for_query(
        self,
        query_text: str,
        categories: set[str] | None = None,
        resource_types: set[str] | None = None,
        top_k: int = 4,
    ) -> RetrievalResult:
        top_k = max(3, min(5, top_k))
        cats = categories or set()
        rtypes = resource_types or set()

        if self._injected_client is not None or (self.qdrant_url and self.qdrant_api_key):
            try:
                docs = self._query_qdrant(query_text, top_k=top_k)
                if docs:
                    return RetrievalResult(
                        documents=docs,
                        used_qdrant=True,
                        used_fallback=False,
                        notice=None,
                    )
                return RetrievalResult(
                    documents=_local_rank(self._local_docs, query_text, cats, rtypes, top_k),
                    used_qdrant=False,
                    used_fallback=True,
                    notice="Qdrant returned no matches — using local AWS guidance fallback.",
                )
            except Exception as exc:
                return RetrievalResult(
                    documents=_local_rank(self._local_docs, query_text, cats, rtypes, top_k),
                    used_qdrant=False,
                    used_fallback=True,
                    notice=f"Qdrant unavailable ({type(exc).__name__}) — using local AWS guidance fallback.",
                )

        return RetrievalResult(
            documents=_local_rank(self._local_docs, query_text, cats, rtypes, top_k),
            used_qdrant=False,
            used_fallback=True,
            notice="Qdrant not configured — using local AWS guidance fallback.",
        )

    def retrieve_for_scan(
        self,
        findings: list[Finding],
        resources: list[ParsedResource],
        top_k_per_query: int = 4,
    ) -> RetrievalResult:
        """Retrieve relevant AWS guidance by findings, or by resource type if no findings exist."""
        collected: dict[str, GuidanceDocument] = {}
        used_qdrant = False
        used_fallback = False
        notice: str | None = None

        if findings:
            # Build unique per-(category, resource_type) queries to stay fast and focused
            queries: list[tuple[str, set[str], set[str]]] = []
            seen_keys: set[tuple[str, str | None]] = set()
            for f in findings:
                key = (f.category, f.resource_type)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                q = f"{f.category.replace('_', ' ')} {f.resource_type or ''} {f.title}".strip()
                cats = {f.category} if f.category else set()
                rtypes = {f.resource_type} if f.resource_type else set()
                queries.append((q, cats, rtypes))
        else:
            # No scanner findings (clean scan or llm_rag mode): retrieve by resource type
            rtypes_unique = sorted({r.resource_type for r in resources if r.resource_type})
            queries = [
                (
                    f"AWS CloudFormation security best practices for {rt}",
                    set(),
                    {rt},
                )
                for rt in rtypes_unique
            ]
            if not queries:
                queries = [("AWS CloudFormation security best practices", set(), set())]

        top_k = max(3, min(5, top_k_per_query))
        if self._injected_client is not None or (self.qdrant_url and self.qdrant_api_key):
            try:
                batches = self._query_qdrant_batch(
                    [q_text for q_text, _, _ in queries],
                    top_k=top_k,
                )
                for docs in batches:
                    for doc in docs:
                        if doc.source_id not in collected:
                            collected[doc.source_id] = doc
                if collected:
                    return RetrievalResult(
                        documents=list(collected.values()),
                        used_qdrant=True,
                        used_fallback=False,
                        notice=None,
                    )
                notice = "Qdrant returned no matches — using local AWS guidance fallback."
                used_fallback = True
            except Exception as exc:
                notice = f"Qdrant unavailable ({type(exc).__name__}) — using local AWS guidance fallback."
                used_fallback = True
        else:
            notice = "Qdrant not configured — using local AWS guidance fallback."
            used_fallback = True

        for q_text, cats, rtypes in queries:
            for doc in _local_rank(self._local_docs, q_text, cats, rtypes, top_k):
                if doc.source_id not in collected:
                    collected[doc.source_id] = doc

        return RetrievalResult(
            documents=list(collected.values()),
            used_qdrant=used_qdrant,
            used_fallback=used_fallback,
            notice=notice,
        )
