"""Unit tests for the remediation validator (written before LLM remediation code)."""

import json
from pathlib import Path

from app.remediation import validate_remediation
from app.scanners import RawScanOutputs, ScannerExecutionError
from app.schemas import Finding

CLEAN_CKV = json.dumps(
    {
        "check_type": "cloudformation",
        "results": {"failed_checks": []},
        "summary": {"passed": 5, "failed": 0, "skipped": 0, "parsing_errors": 0},
    }
)

ORIG_S3_TEMPLATE = """AWSTemplateFormatVersion: '2010-09-09'
Description: Object storage bucket
Resources:
  AppAssetsBucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
      PublicAccessBlockConfiguration:
        BlockPublicAcls: false
        BlockPublicPolicy: false
        IgnorePublicAcls: false
        RestrictPublicBuckets: false
"""

FIXED_S3_TEMPLATE = """AWSTemplateFormatVersion: '2010-09-09'
Description: Object storage bucket
Resources:
  AppAssetsBucket:
    Type: AWS::S3::Bucket
    Properties:
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
        IgnorePublicAcls: true
        RestrictPublicBuckets: true
"""


def _make_s3_finding() -> Finding:
    return Finding(
        id="f-s3-pub",
        scan_id="scan-1",
        sources=["checkov"],
        confirmed=True,
        rule_id="CKV_AWS_20",
        rule_ids=["CKV_AWS_20", "CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55", "CKV_AWS_56"],
        category="s3_public_access",
        finding_kind="security",
        title="S3 bucket allows public access",
        severity="HIGH",
        resource_id="AppAssetsBucket",
        resource_type="AWS::S3::Bucket",
        line=5,
    )


def test_deleted_resource_never_counts_as_resolved() -> None:
    deleted_patch = """AWSTemplateFormatVersion: '2010-09-09'
Resources:
  UnrelatedDummyBucket:
    Type: AWS::S3::Bucket
"""
    resp = validate_remediation(
        scan_id="scan-1",
        original_template=ORIG_S3_TEMPLATE,
        proposed_template=deleted_patch,
        original_findings=[_make_s3_finding()],
        target_finding_ids=["f-s3-pub"],
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=CLEAN_CKV, cfn_lint_json="[]"),
    )

    assert resp.resources_preserved is False
    assert resp.results[0].status == "unresolved"
    assert "AppAssetsBucket" in resp.results[0].reason


def test_renamed_resource_never_counts_as_resolved() -> None:
    renamed_patch = FIXED_S3_TEMPLATE.replace("AppAssetsBucket", "RenamedAssetsBucket")
    resp = validate_remediation(
        scan_id="scan-1",
        original_template=ORIG_S3_TEMPLATE,
        proposed_template=renamed_patch,
        original_findings=[_make_s3_finding()],
        target_finding_ids=["f-s3-pub"],
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=CLEAN_CKV, cfn_lint_json="[]"),
    )

    assert resp.resources_preserved is False
    assert resp.results[0].status == "unresolved"
    assert "AppAssetsBucket" in resp.results[0].reason


def test_valid_fix_passes_all_four_rules_and_is_resolved() -> None:
    resp = validate_remediation(
        scan_id="scan-1",
        original_template=ORIG_S3_TEMPLATE,
        proposed_template=FIXED_S3_TEMPLATE,
        original_findings=[_make_s3_finding()],
        target_finding_ids=["f-s3-pub"],
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=CLEAN_CKV, cfn_lint_json="[]"),
    )

    assert resp.valid_syntax is True
    assert resp.resources_preserved is True
    assert resp.new_findings_count == 0
    assert resp.results[0].status == "resolved"


def test_new_security_finding_prevents_resolution() -> None:
    ckv_with_new_issue = json.dumps(
        {
            "check_type": "cloudformation",
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_AWS_24",
                        "check_name": "Open SSH port 22",
                        "resource": "AWS::EC2::SecurityGroup.ExtraSG",
                        "file_line_range": [12, 18],
                        "check_result": {"result": "FAILED", "evaluated_keys": []},
                    }
                ]
            },
            "summary": {"passed": 4, "failed": 1, "skipped": 0, "parsing_errors": 0},
        }
    )
    resp = validate_remediation(
        scan_id="scan-1",
        original_template=ORIG_S3_TEMPLATE,
        proposed_template=FIXED_S3_TEMPLATE,
        original_findings=[_make_s3_finding()],
        target_finding_ids=["f-s3-pub"],
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=ckv_with_new_issue, cfn_lint_json="[]"),
    )

    assert resp.new_findings_count == 1
    assert resp.results[0].status == "unresolved"
    assert "new security finding" in resp.results[0].reason.lower()


def test_new_cfn_lint_error_or_broken_syntax_is_unresolved() -> None:
    broken_yaml = "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  AppAssetsBucket: [\n"
    resp_syntax = validate_remediation(
        scan_id="scan-1",
        original_template=ORIG_S3_TEMPLATE,
        proposed_template=broken_yaml,
        original_findings=[_make_s3_finding()],
        target_finding_ids=["f-s3-pub"],
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=CLEAN_CKV, cfn_lint_json="[]"),
    )
    assert resp_syntax.valid_syntax is False
    assert resp_syntax.results[0].status == "unresolved"

    cfn_error_json = json.dumps(
        [
            {
                "Level": "Error",
                "Message": "Invalid property FooBar",
                "Location": {"Path": ["Resources", "AppAssetsBucket", "Properties"], "Start": {"LineNumber": 6}},
                "Rule": {"Id": "E3002", "ShortDescription": "Invalid property"},
            }
        ]
    )
    resp_lint = validate_remediation(
        scan_id="scan-1",
        original_template=ORIG_S3_TEMPLATE,
        proposed_template=FIXED_S3_TEMPLATE,
        original_findings=[_make_s3_finding()],
        target_finding_ids=["f-s3-pub"],
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=CLEAN_CKV, cfn_lint_json=cfn_error_json),
    )
    assert resp_lint.valid_syntax is False
    assert resp_lint.results[0].status == "unresolved"
    assert "E3002" in resp_lint.results[0].reason


def test_scanner_failure_during_validation_is_never_resolved() -> None:
    def crash(_p: Path) -> RawScanOutputs:
        raise ScannerExecutionError("checkov", "timed out after 60 seconds.")

    resp = validate_remediation(
        scan_id="scan-1",
        original_template=ORIG_S3_TEMPLATE,
        proposed_template=FIXED_S3_TEMPLATE,
        original_findings=[_make_s3_finding()],
        target_finding_ids=["f-s3-pub"],
        scanner_fn=crash,
    )

    assert resp.valid_syntax is False
    assert resp.results[0].status == "unresolved"
    assert "timed out" in resp.results[0].reason.lower()


def test_ai_only_finding_returns_needs_manual_review() -> None:
    ai_finding = Finding(
        id="f-ai",
        scan_id="scan-1",
        sources=["llm"],
        confirmed=False,
        rule_id="LLM_REVIEW",
        category="ai_review",
        title="Consider KMS customer managed key",
        severity="LOW",
        resource_id="AppAssetsBucket",
        resource_type="AWS::S3::Bucket",
        confidence="medium",
    )
    resp = validate_remediation(
        scan_id="scan-1",
        original_template=ORIG_S3_TEMPLATE,
        proposed_template=FIXED_S3_TEMPLATE,
        original_findings=[ai_finding],
        target_finding_ids=["f-ai"],
        scanner_fn=lambda _p: RawScanOutputs(checkov_json=CLEAN_CKV, cfn_lint_json="[]"),
    )

    assert resp.results[0].status == "needs_manual_review"
