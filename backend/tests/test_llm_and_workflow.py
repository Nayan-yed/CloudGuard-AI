"""Unit tests for LLM analysis, hallucination guards, secret masking in prompts,
retry-once fallback, and all 4 LangGraph scan workflow modes (mocked LLM).
"""

import json
from pathlib import Path

from app.db import get_findings
from app.llm import LLMAdapter, analyze_with_llm
from app.retrieval import GuidanceRetriever, load_knowledge_documents
from app.scanners import RawScanOutputs
from app.schemas import Finding
from app.workflows import run_scan_workflow

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"
SCAN_OUTPUT_DIR = SAMPLES_DIR / "scan_output"

CLEAN_CHECKOV_JSON = (
    '{"check_type":"cloudformation","results":{"failed_checks":[]},'
    '"summary":{"passed":5,"failed":0,"skipped":0,"parsing_errors":0}}'
)


class FakeLLMAdapter(LLMAdapter):
    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def generate_json(
        self,
        system_prompt: str,
        user_prompt: str,
        max_output_tokens: int = 2048,
    ) -> str:
        self.calls.append((system_prompt, user_prompt))
        idx = min(len(self.calls) - 1, len(self.responses) - 1)
        return self.responses[idx]


def test_llm_enriches_with_verified_citations_and_strips_hallucinations() -> None:
    docs = [d for d in load_knowledge_documents() if d.source_id == "aws-s3-block-public-access"]
    scanner_finding = Finding(
        id="f-s3",
        scan_id="scan-1",
        sources=["checkov"],
        confirmed=True,
        rule_id="CKV_AWS_20",
        rule_ids=["CKV_AWS_20", "CKV_AWS_53"],
        category="s3_public_access",
        title="S3 bucket public read",
        severity="HIGH",
        resource_id="AppAssetsBucket",
        resource_type="AWS::S3::Bucket",
        line=5,
        evidence="Properties/AccessControl",
    )

    llm_payload = json.dumps(
        {
            "finding_enrichments": [
                {
                    "finding_id": "f-s3",
                    "explanation": "Enable all four S3 Block Public Access settings to block public ACLs and policies.",
                    "source_ids": [
                        "aws-s3-block-public-access",
                        "hallucinated-fake-doc-999",
                    ],
                }
            ],
            "additional_findings": [
                {
                    "title": "AI vague concern without resource",
                    "category": "ai_review",
                    "severity": "MEDIUM",
                    "resource_id": None,
                    "evidence": None,
                    "explanation": "General concern without specific evidence.",
                    "source_ids": ["aws-s3-block-public-access"],
                },
                {
                    "title": "Legacy ACL used on AppAssetsBucket",
                    "category": "s3_legacy_acl",
                    "severity": "LOW",
                    "resource_id": "AppAssetsBucket",
                    "resource_type": "AWS::S3::Bucket",
                    "line": 8,
                    "evidence": "AccessControl: PublicRead",
                    "explanation": "Prefer bucket policies and BucketOwnerEnforced over legacy ACLs.",
                    "source_ids": ["aws-s3-block-public-access"],
                },
            ],
        }
    )

    adapter = FakeLLMAdapter([llm_payload])
    raw_template = (SAMPLES_DIR / "vuln_public_s3.yaml").read_text(encoding="utf-8")
    result = analyze_with_llm(
        scan_id="scan-1",
        raw_template=raw_template,
        scanner_findings=[scanner_finding],
        retrieved_docs=docs,
        adapter=adapter,
    )

    assert result.llm_succeeded is True
    assert result.notice is None
    assert len(adapter.calls) == 1

    # Scanner finding preserved with immutable severity and confirmed=True
    enriched = next(f for f in result.findings if f.id == "f-s3")
    assert enriched.severity == "HIGH"
    assert enriched.confirmed is True
    assert "Block Public Access" in (enriched.explanation or "")
    # Hallucinated citation must be stripped
    assert [r.source_id for r in enriched.references] == ["aws-s3-block-public-access"]

    # AI-only finding without resource+evidence must be needs_review
    vague = next(f for f in result.findings if f.title == "AI vague concern without resource")
    assert vague.confirmed is False
    assert vague.sources == ["llm"]
    assert vague.confidence == "needs_review"

    # AI-only finding with resource+evidence is medium confidence, confirmed=False
    concrete = next(f for f in result.findings if f.category == "s3_legacy_acl")
    assert concrete.confirmed is False
    assert concrete.sources == ["llm"]
    assert concrete.confidence == "medium"


def test_llm_retry_once_then_succeed_and_fail_gracefully_preserving_scanners() -> None:
    scanner_finding = Finding(
        id="f-1",
        scan_id="scan-2",
        sources=["checkov"],
        confirmed=True,
        rule_id="CKV_AWS_3",
        category="ebs_encryption",
        title="Unencrypted EBS volume",
        severity="HIGH",
        resource_id="AppDataVolume",
        resource_type="AWS::EC2::Volume",
    )

    # First response invalid JSON, second valid JSON -> succeeds on retry
    valid_json = json.dumps(
        {
            "finding_enrichments": [
                {
                    "finding_id": "f-1",
                    "explanation": "Set Encrypted: true on the EBS volume.",
                    "source_ids": [],
                }
            ],
            "additional_findings": [],
        }
    )
    retry_adapter = FakeLLMAdapter(["not valid json {{{", valid_json])
    res_ok = analyze_with_llm(
        scan_id="scan-2",
        raw_template="Resources:\n  AppDataVolume:\n    Type: AWS::EC2::Volume\n",
        scanner_findings=[scanner_finding],
        retrieved_docs=[],
        adapter=retry_adapter,
    )
    assert res_ok.llm_succeeded is True
    assert len(retry_adapter.calls) == 2
    assert res_ok.findings[0].explanation == "Set Encrypted: true on the EBS volume."

    # Both responses invalid JSON -> fail gracefully, keep scanner finding + notice
    fail_adapter = FakeLLMAdapter(["bad1", "bad2"])
    res_fail = analyze_with_llm(
        scan_id="scan-2",
        raw_template="Resources:\n  AppDataVolume:\n    Type: AWS::EC2::Volume\n",
        scanner_findings=[scanner_finding],
        retrieved_docs=[],
        adapter=fail_adapter,
    )
    assert res_fail.llm_succeeded is False
    assert len(fail_adapter.calls) == 2
    assert res_fail.notice and "showing scanner findings only" in res_fail.notice.lower()
    assert len(res_fail.findings) == 1
    assert res_fail.findings[0].id == "f-1"
    assert res_fail.findings[0].confirmed is True


def test_fake_password_and_sample_filename_never_sent_to_llm(tmp_path: Path) -> None:
    db_file = tmp_path / "mask_workflow.db"
    raw = (SAMPLES_DIR / "vuln_hardcoded_password.yaml").read_text(encoding="utf-8")
    ckv_raw = (SCAN_OUTPUT_DIR / "vuln_hardcoded_password.checkov.json").read_text(encoding="utf-8")
    lint_raw = (SCAN_OUTPUT_DIR / "vuln_hardcoded_password.cfn-lint.json").read_text(encoding="utf-8")

    adapter = FakeLLMAdapter([json.dumps({"finding_enrichments": [], "additional_findings": []})])
    retriever = GuidanceRetriever(qdrant_url="", qdrant_api_key="")

    summary = run_scan_workflow(
        content=raw,
        filename="vuln_hardcoded_password.yaml",
        mode="hybrid",
        db_path=db_file,
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=ckv_raw, cfn_lint_json=lint_raw),
        retriever=retriever,
        llm_adapter=adapter,
    )

    assert summary.status == "completed"
    assert len(adapter.calls) == 1
    sys_prompt, user_prompt = adapter.calls[0]
    combined = sys_prompt + "\n" + user_prompt
    assert "FakeTestPassword123!DoNotUse" not in combined
    assert "vuln_hardcoded_password.yaml" not in combined
    assert "<REDACTED_SECRET_1>" in user_prompt
    # Qdrant was turned off -> local fallback notice recorded
    assert any("fallback" in n.lower() for n in summary.notices)


def test_workflow_modes_and_clean_scan_still_calls_llm(tmp_path: Path) -> None:
    raw = (SAMPLES_DIR / "clean_sg_iam.yaml").read_text(encoding="utf-8")
    retriever = GuidanceRetriever(qdrant_url="", qdrant_api_key="")
    empty_llm = json.dumps({"finding_enrichments": [], "additional_findings": []})

    # 1. hybrid on a clean scan (0 scanner findings): must STILL retrieve by resource type & call LLM
    adapter_hybrid = FakeLLMAdapter([empty_llm])
    summary_hybrid = run_scan_workflow(
        content=raw,
        filename="clean_sg_iam.yaml",
        mode="hybrid",
        db_path=tmp_path / "m_hybrid.db",
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=CLEAN_CHECKOV_JSON, cfn_lint_json="[]"),
        retriever=retriever,
        llm_adapter=adapter_hybrid,
    )
    assert summary_hybrid.status == "completed"
    assert len(adapter_hybrid.calls) == 1
    assert "aws-iam-least-privilege" in adapter_hybrid.calls[0][1]

    # 2. llm_only: must NOT run scanners or retrieve guidance
    scanner_called = False

    def fail_if_called(_p: Path) -> RawScanOutputs:
        nonlocal scanner_called
        scanner_called = True
        raise AssertionError("Scanner must not be called in llm_only mode")

    adapter_llm_only = FakeLLMAdapter([empty_llm])
    run_scan_workflow(
        content=raw,
        filename="clean_sg_iam.yaml",
        mode="llm_only",
        db_path=tmp_path / "m_llm_only.db",
        scanner_fn=fail_if_called,
        retriever=retriever,
        llm_adapter=adapter_llm_only,
    )
    assert scanner_called is False
    assert len(adapter_llm_only.calls) == 1
    assert "EXISTING SCANNER FINDINGS" not in adapter_llm_only.calls[0][1]
    assert "None provided." in adapter_llm_only.calls[0][1]

    # 3. llm_rag: must NOT run scanners, MUST retrieve by resource type
    adapter_llm_rag = FakeLLMAdapter([empty_llm])
    run_scan_workflow(
        content=raw,
        filename="clean_sg_iam.yaml",
        mode="llm_rag",
        db_path=tmp_path / "m_llm_rag.db",
        scanner_fn=fail_if_called,
        retriever=retriever,
        llm_adapter=adapter_llm_rag,
    )
    assert scanner_called is False
    assert len(adapter_llm_rag.calls) == 1
    assert "EXISTING SCANNER FINDINGS" not in adapter_llm_rag.calls[0][1]
    assert "aws-iam-least-privilege" in adapter_llm_rag.calls[0][1]

    # 4. scanner_only: must NOT call LLM
    adapter_scanner_only = FakeLLMAdapter([empty_llm])
    summary_scan = run_scan_workflow(
        content=raw,
        filename="clean_sg_iam.yaml",
        mode="scanner_only",
        db_path=tmp_path / "m_scanner_only.db",
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=CLEAN_CHECKOV_JSON, cfn_lint_json="[]"),
        retriever=retriever,
        llm_adapter=adapter_scanner_only,
    )
    assert len(adapter_scanner_only.calls) == 0
    assert get_findings(summary_scan.id, db_path=tmp_path / "m_scanner_only.db") == []
