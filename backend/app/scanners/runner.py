"""Subprocess runner for Checkov and cfn-lint (FastAPI-independent).

Resolves scanner executables dynamically from the running Python interpreter's
Scripts/bin directory and prepends that directory to PATH so checkov.cmd finds
the right Python interpreter on every developer's machine.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TIMEOUT_SECONDS = 60


class ScannerExecutionError(RuntimeError):
    """Raised when a scanner fails, times out, or returns empty/unreadable output."""

    def __init__(self, scanner: str, message: str) -> None:
        super().__init__(f"{scanner} failed: {message}")
        self.scanner = scanner
        self.message = message


@dataclass
class RawScanOutputs:
    checkov_json: str
    cfn_lint_json: str


def _scripts_dir() -> Path:
    return Path(sys.executable).resolve().parent


def _resolve_binary(env_var: str, candidates: list[str]) -> str:
    override = os.environ.get(env_var, "").strip()
    if override:
        override_path = Path(override)
        if override_path.is_file():
            return str(override_path)
        found = shutil.which(override)
        if found:
            return found

    scripts = _scripts_dir()
    for name in candidates:
        candidate = scripts / name
        if candidate.is_file():
            return str(candidate)

    return candidates[0]


def _build_env() -> dict[str, str]:
    env = os.environ.copy()
    scripts = str(_scripts_dir())
    current_path = env.get("PATH", "")
    path_entries = current_path.split(os.pathsep) if current_path else []
    if not path_entries or Path(path_entries[0]).resolve() != Path(scripts).resolve():
        env["PATH"] = f"{scripts}{os.pathsep}{current_path}" if current_path else scripts
    env.setdefault("BC_SKIP_MAPPING", "TRUE")
    env.setdefault("LOG_LEVEL", "ERROR")
    return env


def _get_timeout(timeout_seconds: int | None) -> int:
    if timeout_seconds is not None:
        return timeout_seconds
    raw = os.environ.get("SCANNER_TIMEOUT_SECONDS", "").strip()
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            pass
    return DEFAULT_TIMEOUT_SECONDS


def run_checkov(template_path: Path, timeout_seconds: int | None = None) -> str:
    binary = _resolve_binary("CHECKOV_BIN", ["checkov.cmd", "checkov.exe", "checkov"])
    timeout = _get_timeout(timeout_seconds)
    cmd = [
        binary,
        "-f",
        str(template_path),
        "--framework",
        "cloudformation",
        "-o",
        "json",
        "--quiet",
        "--compact",
        "--skip-download",
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_build_env(),
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerExecutionError(
            "checkov", f"timed out after {timeout} seconds."
        ) from exc
    except OSError as exc:
        raise ScannerExecutionError(
            "checkov", f"could not execute '{binary}': {exc}"
        ) from exc

    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    if not stdout:
        detail = stderr or f"empty output (exit code {proc.returncode})"
        raise ScannerExecutionError("checkov", detail)

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError(
            "checkov",
            f"unreadable JSON output (exit code {proc.returncode}): {exc}",
        ) from exc

    reports = parsed if isinstance(parsed, list) else [parsed]
    for report in reports:
        if not isinstance(report, dict):
            raise ScannerExecutionError("checkov", "unexpected JSON report structure.")
        parsing_errors = report.get("summary", {}).get("parsing_errors", 0)
        if isinstance(parsing_errors, int) and parsing_errors > 0:
            raise ScannerExecutionError(
                "checkov",
                f"reported {parsing_errors} template parsing error(s).",
            )

    return stdout


def run_cfn_lint(template_path: Path, timeout_seconds: int | None = None) -> str:
    binary = _resolve_binary("CFN_LINT_BIN", ["cfn-lint.exe", "cfn-lint.cmd", "cfn-lint"])
    timeout = _get_timeout(timeout_seconds)
    cmd = [binary, str(template_path), "-f", "json"]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_build_env(),
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerExecutionError(
            "cfn-lint", f"timed out after {timeout} seconds."
        ) from exc
    except OSError as exc:
        raise ScannerExecutionError(
            "cfn-lint", f"could not execute '{binary}': {exc}"
        ) from exc

    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    if not stdout:
        detail = stderr or f"empty output (exit code {proc.returncode})"
        raise ScannerExecutionError("cfn-lint", detail)

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError(
            "cfn-lint",
            f"unreadable JSON output (exit code {proc.returncode}): {exc}",
        ) from exc

    if not isinstance(parsed, list):
        raise ScannerExecutionError("cfn-lint", "expected a JSON list of findings.")

    return stdout


def run_all_scanners(
    template_path: Path,
    timeout_seconds: int | None = None,
) -> RawScanOutputs:
    with ThreadPoolExecutor(max_workers=2) as pool:
        ckv_future = pool.submit(run_checkov, template_path, timeout_seconds)
        lint_future = pool.submit(run_cfn_lint, template_path, timeout_seconds)
        checkov_json = ckv_future.result()
        cfn_lint_json = lint_future.result()
    return RawScanOutputs(
        checkov_json=checkov_json,
        cfn_lint_json=cfn_lint_json,
    )
