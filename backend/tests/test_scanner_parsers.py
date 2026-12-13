"""Unit tests for Checkov/cfn-lint parsers and merger using real JSON outputs."""

import json
from pathlib import Path

from app.scanners import (
    compute_severity_counts,
    load_severity_map,
    merge_findings,
    parse_cfn_lint_output,
    parse_checkov_output,
)

SCAN_OUTPUT_DIR = Path(__file__).resolve().parents[2] / "samples" / "scan_output"


def test_parse_and_merge_public_s3_real_output() -> None:
    smap = load_severity_map()
    ckv_raw = (SCAN_OUTPUT_DIR / "vuln_public_s3.checkov.json").read_text(encoding="utf-8")
    lint_raw = (SCAN_OUTPUT_DIR / "vuln_public_s3.cfn-lint.json").read_text(encoding="utf-8")

    ckv_findings = parse_checkov_output(ckv_raw, scan_id="s1", severity_map=smap)
    lint_findings = parse_cfn_lint_output(
        lint_raw,
        scan_id="s1",
        severity_map=smap,
        resource_types_by_id={"AppAssetsBucket": "AWS::S3::Bucket"},
    )
    merged = merge_findings([*ckv_findings, *lint_findings])

    by_cat = {(f.resource_id, f.category, f.finding_kind): f for f in merged}

    # 5 Checkov public S3 checks must merge into 1 finding keeping all 5 rule IDs
    pub = by_cat[("AppAssetsBucket", "s3_public_access", "security")]
    assert pub.severity == "HIGH"
    assert set(pub.rule_ids) == {
        "CKV_AWS_20",
        "CKV_AWS_53",
        "CKV_AWS_54",
        "CKV_AWS_55",
        "CKV_AWS_56",
    }
    assert pub.sources == ["checkov"]
    assert pub.confirmed is True

    # Best-practice S3 findings must be LOW
    assert by_cat[("AppAssetsBucket", "s3_logging", "security")].severity == "LOW"
    assert by_cat[("AppAssetsBucket", "s3_versioning", "security")].severity == "LOW"

    # cfn-lint E3045 & W3045 must be labeled as correctness, not security
    corr = by_cat[("AppAssetsBucket", "cfn_correctness", "correctness")]
    assert corr.finding_kind == "correctness"
    assert corr.severity == "UNRATED"
    assert set(corr.rule_ids) == {"E3045", "W3045"}


def test_parse_and_merge_wildcard_iam_real_output() -> None:
    smap = load_severity_map()
    ckv_raw = (SCAN_OUTPUT_DIR / "vuln_wildcard_iam.checkov.json").read_text(encoding="utf-8")
    findings = merge_findings(parse_checkov_output(ckv_raw, scan_id="s2", severity_map=smap))

    assert len(findings) == 1
    f = findings[0]
    assert f.resource_id == "AppWorkerRole"
    assert f.category == "iam_wildcard"
    assert f.severity == "CRITICAL"
    assert set(f.rule_ids) == {
        "CKV_AWS_62",
        "CKV_AWS_63",
        "CKV_AWS_107",
        "CKV_AWS_108",
        "CKV_AWS_109",
        "CKV_AWS_110",
        "CKV_AWS_111",
    }


def test_cfn_lint_w2501_and_w1011_are_security_findings() -> None:
    smap = load_severity_map()

    pw_raw = (SCAN_OUTPUT_DIR / "vuln_hardcoded_password.cfn-lint.json").read_text(encoding="utf-8")
    pw_findings = parse_cfn_lint_output(
        pw_raw,
        scan_id="s3",
        severity_map=smap,
        resource_types_by_id={"AnalyticsDatabase": "AWS::RDS::DBInstance"},
    )
    by_rule = {f.rule_id: f for f in pw_findings}
    assert by_rule["W2501"].finding_kind == "security"
    assert by_rule["W2501"].category == "hardcoded_secret"
    assert by_rule["W2501"].severity == "CRITICAL"
    assert by_rule["W2501"].resource_id == "AnalyticsDatabase"
    assert by_rule["W3691"].finding_kind == "correctness"
    assert by_rule["W3691"].severity == "UNRATED"

    rds_raw = (SCAN_OUTPUT_DIR / "vuln_rds_unencrypted_public.cfn-lint.json").read_text(encoding="utf-8")
    rds_findings = parse_cfn_lint_output(
        rds_raw,
        scan_id="s4",
        severity_map=smap,
        resource_types_by_id={"AppDatabase": "AWS::RDS::DBInstance"},
    )
    rds_by_rule = {f.rule_id: f for f in rds_findings}
    assert rds_by_rule["W1011"].finding_kind == "security"
    assert rds_by_rule["W1011"].category == "secret_management"
    assert rds_by_rule["W1011"].severity == "MEDIUM"
    assert rds_by_rule["W3691"].finding_kind == "correctness"


def test_best_practice_rds_findings_are_low_and_unmapped_is_unrated() -> None:
    smap = load_severity_map()
    rds_raw = (SCAN_OUTPUT_DIR / "vuln_rds_unencrypted_public.checkov.json").read_text(encoding="utf-8")
    findings = merge_findings(parse_checkov_output(rds_raw, scan_id="s5", severity_map=smap))
    by_rule = {f.rule_id: f for f in findings}

    assert by_rule["CKV_AWS_118"].severity == "LOW"
    assert by_rule["CKV_AWS_157"].severity == "LOW"
    assert by_rule["CKV_AWS_161"].severity == "LOW"
    assert by_rule["CKV_AWS_17"].severity == "CRITICAL"
    assert by_rule["CKV_AWS_16"].severity == "HIGH"

    counts = compute_severity_counts(findings)
    assert counts.CRITICAL == 1
    assert counts.HIGH == 1
    assert counts.LOW == 3

    # Unmapped Checkov rule must show as UNRATED
    fake_unmapped = json.dumps(
        {
            "check_type": "cloudformation",
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_AWS_999999",
                        "check_name": "Future unmapped rule",
                        "resource": "AWS::S3::Bucket.TestBucket",
                        "file_line_range": [5, 10],
                        "check_result": {"result": "FAILED", "evaluated_keys": []},
                    }
                ]
            },
        }
    )
    unmapped_findings = parse_checkov_output(fake_unmapped, scan_id="s6", severity_map=smap)
    assert len(unmapped_findings) == 1
    assert unmapped_findings[0].severity == "UNRATED"
