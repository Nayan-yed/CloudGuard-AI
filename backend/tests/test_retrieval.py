"""Unit tests for knowledge loading, Qdrant retrieval, and local fallback."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.retrieval import GuidanceRetriever, load_knowledge_documents
from app.schemas import Finding, ParsedResource


def test_load_knowledge_documents_valid_aws_urls() -> None:
    docs = load_knowledge_documents()
    assert len(docs) == 14
    for doc in docs:
        assert doc.source_id
        assert doc.title
        assert doc.url.startswith("https://docs.aws.amazon.com/")
        assert doc.accessed_date == "2026-12-14"
        assert doc.content


def test_local_fallback_when_qdrant_unconfigured() -> None:
    retriever = GuidanceRetriever(qdrant_url="", qdrant_api_key="")
    finding = Finding(
        id="f-1",
        scan_id="s-1",
        sources=["checkov"],
        confirmed=True,
        rule_id="CKV_AWS_20",
        category="s3_public_access",
        title="S3 bucket public read",
        severity="HIGH",
        resource_id="AppAssetsBucket",
        resource_type="AWS::S3::Bucket",
    )
    res = retriever.retrieve_for_scan(findings=[finding], resources=[], top_k_per_query=3)
    assert res.used_fallback is True
    assert res.used_qdrant is False
    assert res.notice and "fallback" in res.notice.lower()
    source_ids = [d.source_id for d in res.documents]
    assert "aws-s3-block-public-access" in source_ids


def test_local_fallback_when_qdrant_raises_error(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_client = MagicMock()
    fake_client.query_points.side_effect = RuntimeError("Qdrant connection refused")
    monkeypatch.setattr("app.retrieval.retriever.embed_texts", lambda texts: [[0.0] * 384 for _ in texts])

    retriever = GuidanceRetriever(
        qdrant_url="https://example.qdrant.io",
        qdrant_api_key="dummy",
        qdrant_client=fake_client,
    )
    res = retriever.retrieve_for_query(
        query_text="Security group allows SSH port 22 from 0.0.0.0/0",
        categories={"network_open_ssh"},
        resource_types={"AWS::EC2::SecurityGroup"},
        top_k=3,
    )
    assert res.used_fallback is True
    assert res.used_qdrant is False
    assert res.notice and "Qdrant unavailable" in res.notice
    assert any(d.source_id in ("aws-ec2-security-groups", "aws-ec2-sg-rules") for d in res.documents)


def test_qdrant_retrieval_uses_injected_client(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_client = MagicMock()
    fake_client.query_points.return_value = SimpleNamespace(
        points=[
            SimpleNamespace(payload={"source_id": "aws-s3-block-public-access"}),
            SimpleNamespace(payload={"source_id": "aws-s3-server-access-logging"}),
            SimpleNamespace(payload={"source_id": "aws-s3-versioning"}),
        ]
    )
    monkeypatch.setattr("app.retrieval.retriever.embed_texts", lambda texts: [[0.1] * 384 for _ in texts])

    retriever = GuidanceRetriever(
        qdrant_url="https://example.qdrant.io",
        qdrant_api_key="dummy",
        qdrant_client=fake_client,
    )
    res = retriever.retrieve_for_query("public s3 bucket", top_k=3)
    assert res.used_qdrant is True
    assert res.used_fallback is False
    assert res.notice is None
    assert [d.source_id for d in res.documents] == [
        "aws-s3-block-public-access",
        "aws-s3-server-access-logging",
        "aws-s3-versioning",
    ]


def test_retrieval_by_resource_type_when_no_findings() -> None:
    retriever = GuidanceRetriever(qdrant_url="", qdrant_api_key="")
    resources = [
        ParsedResource(logical_id="AppSG", resource_type="AWS::EC2::SecurityGroup", line=10),
        ParsedResource(logical_id="AppRole", resource_type="AWS::IAM::Role", line=25),
    ]
    res = retriever.retrieve_for_scan(findings=[], resources=resources, top_k_per_query=3)
    source_ids = {d.source_id for d in res.documents}
    assert "aws-iam-least-privilege" in source_ids
    assert "aws-ec2-security-groups" in source_ids or "aws-ec2-sg-rules" in source_ids
