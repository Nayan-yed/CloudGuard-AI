"""Tests ensuring scanner crashes, timeouts, and empty/corrupt output fail scans."""

import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.scanners import ScannerExecutionError, run_cfn_lint, run_checkov

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


def test_run_checkov_timeout_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def fake_run(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd="checkov", timeout=5)

    monkeypatch.setattr("app.scanners.runner.subprocess.run", fake_run)
    with pytest.raises(ScannerExecutionError, match="timed out"):
        run_checkov(tmp_path / "t.yaml", timeout_seconds=5)


def test_run_checkov_empty_output_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    proc = MagicMock(returncode=1, stdout="", stderr="ModuleNotFoundError: checkov")
    monkeypatch.setattr("app.scanners.runner.subprocess.run", lambda *_a, **_kw: proc)
    with pytest.raises(ScannerExecutionError, match="ModuleNotFoundError"):
        run_checkov(tmp_path / "t.yaml")


def test_run_checkov_corrupt_json_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    proc = MagicMock(returncode=1, stdout="{not-valid-json", stderr="")
    monkeypatch.setattr("app.scanners.runner.subprocess.run", lambda *_a, **_kw: proc)
    with pytest.raises(ScannerExecutionError, match="unreadable JSON"):
        run_checkov(tmp_path / "t.yaml")


def test_run_cfn_lint_empty_output_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    proc = MagicMock(returncode=1, stdout="", stderr="crash")
    monkeypatch.setattr("app.scanners.runner.subprocess.run", lambda *_a, **_kw: proc)
    with pytest.raises(ScannerExecutionError, match="crash"):
        run_cfn_lint(tmp_path / "t.yaml")


def test_api_marks_scan_failed_never_clean_on_scanner_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "fail_test.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))

    def boom(_path: Path):
        raise ScannerExecutionError("checkov", "empty output (exit code 1)")

    monkeypatch.setattr("app.services.scan_service.run_all_scanners", boom)

    yaml_bytes = (SAMPLES_DIR / "vuln_public_s3.yaml").read_bytes()
    with TestClient(app) as client:
        resp = client.post(
            "/api/scans",
            files={"file": ("vuln_public_s3.yaml", yaml_bytes, "text/yaml")},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["status"] == "failed"
        assert data["finding_count"] == 0
        assert data["error"] and "checkov failed" in data["error"].lower()

        # Persisted scan must also report failed status after retrieval
        loaded = client.get(f"/api/scans/{data['id']}")
        assert loaded.status_code == 200
        assert loaded.json()["status"] == "failed"
        assert loaded.json()["error"] == data["error"]
