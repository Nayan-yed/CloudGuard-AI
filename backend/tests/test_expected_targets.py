"""End-to-end API test verifying all 7 target issues in samples/expected.json."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_PATH = REPO_ROOT / "samples" / "expected.json"


def test_all_seven_expected_targets_detected_through_api(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "expected_targets.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    # Keep unit/API target verification offline (no real LLM or Qdrant calls)
    monkeypatch.setenv("QDRANT_URL", "")
    monkeypatch.setenv("QDRANT_API_KEY", "")
    monkeypatch.setenv("LLM_API_KEY", "")

    expected_data = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    total_targets = 0
    matched_targets = 0

    with TestClient(app) as client:
        for sample in expected_data["samples"]:
            sample_path = REPO_ROOT / sample["file"]
            resp = client.post(
                "/api/scans",
                files={"file": (sample_path.name, sample_path.read_bytes(), "text/yaml")},
            )
            assert resp.status_code == 201, f"{sample['file']} failed upload: {resp.text}"
            summary = resp.json()
            assert summary["status"] == "completed", (
                f"{sample['file']} scan did not complete: {summary.get('error')}"
            )

            findings_resp = client.get(f"/api/scans/{summary['id']}/findings")
            assert findings_resp.status_code == 200
            findings = findings_resp.json()["findings"]

            found_security_keys = {
                (f["resource_id"], f["category"])
                for f in findings
                if f["finding_kind"] == "security"
            }

            for target in sample["target_issues"]:
                total_targets += 1
                key = (target["resource_id"], target["category"])
                assert key in found_security_keys, (
                    f"Missing target {key} in {sample['file']}. "
                    f"Found security keys: {sorted(found_security_keys)}"
                )
                matched_targets += 1

    assert total_targets == 7
    assert matched_targets == 7
