"""Mocked unit and API tests for remediation proposal, masked diff/reports,
truncation rejection, and validation persistence.
"""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db import get_raw_template
from app.llm import LLMAdapter, LLMError
from app.main import app
from app.remediation import RemediationError, propose_remediation
from app.scanners import RawScanOutputs

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"
SCAN_OUTPUT_DIR = SAMPLES_DIR / "scan_output"

CLEAN_CKV = json.dumps(
    {
        "check_type": "cloudformation",
        "results": {"failed_checks": []},
        "summary": {"passed": 5, "failed": 0, "skipped": 0, "parsing_errors": 0},
    }
)


class StubRemediationLLM(LLMAdapter):
    def __init__(self, response_text: str | None = None, error: Exception | None = None) -> None:
        self.response_text = response_text
        self.error = error
        self.last_prompt: str = ""
        self.last_max_tokens: int = 0

    def generate_json(
        self,
        system_prompt: str,
        user_prompt: str,
        max_output_tokens: int = 2048,
    ) -> str:
        self.last_prompt = system_prompt + "\n" + user_prompt
        self.last_max_tokens = max_output_tokens
        if self.error:
            raise self.error
        return self.response_text or "{}"


def test_hardcoded_password_remediation_masks_diff_and_reports_and_notes_aws_prereq(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "rem_pw.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("QDRANT_URL", "")
    monkeypatch.setenv("QDRANT_API_KEY", "")
    monkeypatch.setenv("LLM_API_KEY", "")

    pw_template = (SAMPLES_DIR / "vuln_hardcoded_password.yaml").read_text(encoding="utf-8")
    ckv_raw = (SCAN_OUTPUT_DIR / "vuln_hardcoded_password.checkov.json").read_text(encoding="utf-8")
    lint_raw = (SCAN_OUTPUT_DIR / "vuln_hardcoded_password.cfn-lint.json").read_text(encoding="utf-8")

    monkeypatch.setattr(
        "app.services.scan_service.run_all_scanners",
        lambda _p: RawScanOutputs(checkov_json=ckv_raw, cfn_lint_json=lint_raw),
    )

    fixed_pw_template = pw_template.replace(
        "FakeTestPassword123!DoNotUse",
        "'{{resolve:secretsmanager:analytics-db-secret:SecretString:password}}'",
    )
    stub_llm = StubRemediationLLM(
        response_text=json.dumps(
            {
                "proposed_template": fixed_pw_template,
                "summary": "Replaced hard-coded MasterUserPassword with a Secrets Manager dynamic reference.",
                "risks": [],
            }
        )
    )
    monkeypatch.setattr("app.remediation.generator.HostedLLMAdapter", lambda: stub_llm)
    monkeypatch.setattr(
        "app.remediation.validator.run_all_scanners",
        lambda _p: RawScanOutputs(checkov_json=CLEAN_CKV, cfn_lint_json="[]"),
    )

    with TestClient(app) as client:
        scan_resp = client.post(
            "/api/scans",
            files={"file": ("vuln_hardcoded_password.yaml", pw_template.encode("utf-8"), "text/yaml")},
        )
        assert scan_resp.status_code == 201
        scan_id = scan_resp.json()["id"]

        findings = client.get(f"/api/scans/{scan_id}/findings").json()["findings"]
        secret_finding = next(f for f in findings if f["category"] == "hardcoded_secret")

        # 1. Propose fix
        rem_resp = client.post(
            f"/api/scans/{scan_id}/remediate",
            json={"finding_ids": [secret_finding["id"]]},
        )
        assert rem_resp.status_code == 201
        proposal = rem_resp.json()

        # Larger output token budget used for remediation
        assert stub_llm.last_max_tokens >= 8192
        # Secret never sent to LLM, never restored, never shown in diff (including removed line!)
        assert "FakeTestPassword123!DoNotUse" not in stub_llm.last_prompt
        assert "FakeTestPassword123!DoNotUse" not in proposal["proposed_template"]
        assert "FakeTestPassword123!DoNotUse" not in proposal["diff"]
        assert "<REDACTED_SECRET_1>" in proposal["diff"]
        assert "already exist" in proposal["summary"].lower()

        # Original uploaded template in SQLite must NOT be overwritten
        assert get_raw_template(scan_id, db_path=db_file) == pw_template

        # 2. Validate fix
        val_resp = client.post(
            f"/api/scans/{scan_id}/validate-remediation",
            json={
                "remediation_id": proposal["id"],
                "finding_ids": [secret_finding["id"]],
                "proposed_template": proposal["proposed_template"],
            },
        )
        assert val_resp.status_code == 200
        val_data = val_resp.json()
        assert val_data["valid_syntax"] is True
        assert val_data["resources_preserved"] is True
        assert val_data["results"][0]["status"] == "resolved"

        # 3. Export Markdown & JSON reports — secret must NEVER appear in either
        md_resp = client.get(f"/api/scans/{scan_id}/report?format=markdown")
        assert md_resp.status_code == 200
        md_content = md_resp.json()["content"]
        assert "CloudGuard AI Security Report" in md_content
        assert "FakeTestPassword123!DoNotUse" not in md_content

        json_resp = client.get(f"/api/scans/{scan_id}/report?format=json")
        assert json_resp.status_code == 200
        json_text = json.dumps(json_resp.json()["content"])
        assert "FakeTestPassword123!DoNotUse" not in json_text
        assert json_resp.json()["content"]["validation"]["results"][0]["status"] == "resolved"


def test_remediation_rejects_truncated_or_cutoff_template() -> None:
    s3_raw = (SAMPLES_DIR / "vuln_public_s3.yaml").read_text(encoding="utf-8")
    from app.schemas import Finding

    finding = Finding(
        id="f-1",
        scan_id="s-1",
        sources=["checkov"],
        confirmed=True,
        rule_id="CKV_AWS_20",
        category="s3_public_access",
        title="Public S3",
        severity="HIGH",
        resource_id="AppAssetsBucket",
        resource_type="AWS::S3::Bucket",
    )

    # Case 1: Adapter reports MAX_TOKENS truncation
    with pytest.raises(RemediationError, match="truncated"):
        propose_remediation(
            scan_id="s-1",
            raw_template=s3_raw,
            all_findings=[finding],
            finding_ids=["f-1"],
            adapter=StubRemediationLLM(error=LLMError("Gemini output was truncated (MAX_TOKENS).")),
        )

    # Case 2: LLM returns cut-off unparseable YAML inside JSON
    cutoff_resp = json.dumps(
        {
            "proposed_template": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  AppAssetsBucket: [\n",
            "summary": "Partial fix",
            "risks": [],
        }
    )
    with pytest.raises(RemediationError, match="cut off or invalid"):
        propose_remediation(
            scan_id="s-1",
            raw_template=s3_raw,
            all_findings=[finding],
            finding_ids=["f-1"],
            adapter=StubRemediationLLM(response_text=cutoff_resp),
        )
