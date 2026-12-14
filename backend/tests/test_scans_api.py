import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.scanners import RawScanOutputs

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"
CLEAN_CHECKOV_JSON = (
    '{"check_type":"cloudformation","results":{"failed_checks":[]},'
    '"summary":{"passed":1,"failed":0,"skipped":0,"parsing_errors":0}}'
)


def _mock_clean_scanners(_path: Path) -> RawScanOutputs:
    return RawScanOutputs(checkov_json=CLEAN_CHECKOV_JSON, cfn_lint_json="[]")


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "test_cloudguard.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("QDRANT_URL", "")
    monkeypatch.setenv("QDRANT_API_KEY", "")
    monkeypatch.setenv("LLM_API_KEY", "")
    monkeypatch.setattr("app.services.scan_service.run_all_scanners", _mock_clean_scanners)
    with TestClient(app) as test_client:
        yield test_client


def test_upload_valid_yaml_with_intrinsic_tags_and_persist_after_reload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "persist.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("QDRANT_URL", "")
    monkeypatch.setenv("QDRANT_API_KEY", "")
    monkeypatch.setenv("LLM_API_KEY", "")
    monkeypatch.setattr("app.services.scan_service.run_all_scanners", _mock_clean_scanners)

    yaml_bytes = (SAMPLES_DIR / "clean_s3_private.yaml").read_bytes()
    with TestClient(app) as client_one:
        resp = client_one.post(
            "/api/scans",
            files={"file": ("clean_s3_private.yaml", yaml_bytes, "text/yaml")},
        )
    assert resp.status_code == 201
    created = resp.json()
    assert created["iac_type"] == "cloudformation"
    assert created["status"] == "completed"
    assert created["resource_count"] == 2
    by_id = {r["logical_id"]: r for r in created["resources"]}
    assert set(by_id.keys()) == {"AccessLogsBucket", "AppDataBucket"}
    assert by_id["AccessLogsBucket"]["resource_type"] == "AWS::S3::Bucket"
    assert by_id["AppDataBucket"]["references"] == ["AccessLogsBucket"]
    assert by_id["AccessLogsBucket"]["line"] is not None

    # Simulate app restart with a fresh TestClient reading from the same SQLite DB
    with TestClient(app) as client_two:
        get_resp = client_two.get(f"/api/scans/{created['id']}")
        findings_resp = client_two.get(f"/api/scans/{created['id']}/findings")

    assert get_resp.status_code == 200
    loaded = get_resp.json()
    assert loaded["id"] == created["id"]
    assert loaded["resource_count"] == 2
    assert loaded["resources"] == created["resources"]

    assert findings_resp.status_code == 200
    assert findings_resp.json() == {"scan_id": created["id"], "findings": []}


def test_upload_valid_json_template(client: TestClient) -> None:
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "AppBucket": {
                "Type": "AWS::S3::Bucket",
            },
            "AppRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": {"Fn::Sub": "${AppBucket}-reader"},
                },
            },
        },
    }
    payload = json.dumps(template, indent=2).encode("utf-8")
    resp = client.post(
        "/api/scans",
        files={"file": ("valid_template.json", payload, "application/json")},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["filename"] == "valid_template.json"
    assert data["resource_count"] == 2
    by_id = {r["logical_id"]: r for r in data["resources"]}
    assert by_id["AppBucket"]["resource_type"] == "AWS::S3::Bucket"
    assert by_id["AppRole"]["resource_type"] == "AWS::IAM::Role"
    assert by_id["AppRole"]["references"] == ["AppBucket"]


def test_upload_malformed_file_returns_400_with_line(client: TestClient) -> None:
    malformed = b"AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  BadBucket: [\n"
    resp = client.post(
        "/api/scans",
        files={"file": ("malformed.yaml", malformed, "text/yaml")},
    )
    assert resp.status_code == 400
    detail = resp.json()["detail"].lower()
    assert "syntax error" in detail
    assert "line" in detail


def test_upload_oversized_file_returns_413(client: TestClient) -> None:
    oversized = b"a" * (1_048_576 + 10)
    resp = client.post(
        "/api/scans",
        files={"file": ("huge.yaml", oversized, "text/yaml")},
    )
    assert resp.status_code == 413
    assert "1 mb" in resp.json()["detail"].lower()


def test_upload_missing_resources_section_returns_400(client: TestClient) -> None:
    no_resources = b"AWSTemplateFormatVersion: '2010-09-09'\nDescription: No resources here\n"
    resp = client.post(
        "/api/scans",
        files={"file": ("no_resources.yaml", no_resources, "text/yaml")},
    )
    assert resp.status_code == 400
    assert "resources" in resp.json()["detail"].lower()


def test_upload_empty_and_unsupported_extension_returns_400(client: TestClient) -> None:
    empty_resp = client.post(
        "/api/scans",
        files={"file": ("empty.yaml", b"", "text/yaml")},
    )
    assert empty_resp.status_code == 400
    assert "empty" in empty_resp.json()["detail"].lower()

    bad_ext_resp = client.post(
        "/api/scans",
        files={"file": ("notes.txt", b"hello", "text/plain")},
    )
    assert bad_ext_resp.status_code == 400
    assert "unsupported" in bad_ext_resp.json()["detail"].lower()


def test_sample_endpoint_and_path_traversal_guard(client: TestClient) -> None:
    ok = client.get("/api/samples/clean_sg_iam.yaml")
    assert ok.status_code == 200
    assert "AppSecurityGroup" in ok.text

    blocked = client.get("/api/samples/..%2FAGENTS.md")
    assert blocked.status_code in (400, 404)
