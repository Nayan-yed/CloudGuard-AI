from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.schemas import (
    Finding,
    FindingsResponse,
    ParsedResource,
    Reference,
    RemediationProposal,
    RemediationRequest,
    ReportResponse,
    ScanSummary,
    SeverityCounts,
    ValidateRemediationRequest,
    ValidateRemediationResponse,
    FindingValidationResult,
)


def test_finding_contract_valid() -> None:
    finding = Finding(
        id="f-1",
        scan_id="scan-1",
        sources=["checkov"],
        confirmed=True,
        rule_id="CKV_AWS_20",
        rule_ids=["CKV_AWS_20"],
        category="s3_public_access",
        title="S3 Bucket has an ACL defined which allows public READ access",
        severity="HIGH",
        resource_id="PublicBucket",
        resource_type="AWS::S3::Bucket",
        line=8,
        evidence="AccessControl: PublicRead",
        explanation="Public read ACL exposes bucket objects to the internet.",
        references=[
            Reference(
                source_id="aws-s3-block-public-access",
                title="Blocking public access to your Amazon S3 storage",
                url="https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
            )
        ],
        confidence="high",
    )
    data = finding.model_dump()
    assert data["id"] == "f-1"
    assert data["sources"] == ["checkov"]
    assert data["confirmed"] is True
    assert data["severity"] == "HIGH"
    assert data["references"][0]["source_id"] == "aws-s3-block-public-access"


def test_finding_rejects_empty_sources_and_invalid_severity() -> None:
    with pytest.raises(ValidationError):
        Finding(
            id="f-2",
            scan_id="scan-1",
            sources=[],
            confirmed=False,
            rule_id="LLM_001",
            category="iam_wildcard",
            title="Wildcard IAM policy",
            severity="HIGH",
        )

    with pytest.raises(ValidationError):
        Finding(
            id="f-3",
            scan_id="scan-1",
            sources=["llm"],
            confirmed=False,
            rule_id="LLM_001",
            category="iam_wildcard",
            title="Wildcard IAM policy",
            severity="SEVERE",  # type: ignore[arg-type]
        )


def test_scan_remediation_and_report_contracts() -> None:
    now = datetime.now(timezone.utc)
    scan = ScanSummary(
        id="scan-1",
        filename="template.yaml",
        iac_type="cloudformation",
        status="completed",
        created_at=now,
        resource_count=1,
        resources=[
            ParsedResource(
                logical_id="PublicBucket",
                resource_type="AWS::S3::Bucket",
                line=6,
                references=[],
            )
        ],
        finding_count=1,
        severity_counts=SeverityCounts(HIGH=1),
    )
    assert scan.iac_type == "cloudformation"
    assert scan.severity_counts.HIGH == 1

    findings_resp = FindingsResponse(scan_id="scan-1", findings=[])
    assert findings_resp.scan_id == "scan-1"

    rem_req = RemediationRequest(finding_ids=["f-1", "f-2"])
    assert len(rem_req.finding_ids) == 2

    proposal = RemediationProposal(
        id="rem-1",
        scan_id="scan-1",
        finding_ids=["f-1"],
        proposed_template="AWSTemplateFormatVersion: '2010-09-09'\nResources: {}",
        diff="--- a\n+++ b",
        summary="Blocked public access on S3 bucket.",
        created_at=now,
    )
    assert proposal.finding_ids == ["f-1"]

    val_req = ValidateRemediationRequest(
        remediation_id="rem-1",
        finding_ids=["f-1"],
        proposed_template=proposal.proposed_template,
    )
    val_resp = ValidateRemediationResponse(
        remediation_id=val_req.remediation_id,
        scan_id="scan-1",
        valid_syntax=True,
        resources_preserved=True,
        new_findings_count=0,
        results=[
            FindingValidationResult(
                finding_id="f-1",
                status="resolved",
                reason="Original check no longer fails and all resources preserved.",
            )
        ],
    )
    assert val_resp.results[0].status == "resolved"

    report = ReportResponse(scan_id="scan-1", format="markdown", content="# Report")
    assert report.format == "markdown"
