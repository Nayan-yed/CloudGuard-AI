"""FastAPI-independent scan orchestration service (Phase 2).

Parse -> run Checkov & cfn-lint -> normalize -> merge -> persist in SQLite.
"""

from __future__ import annotations

import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from uuid import uuid4

from app.db import save_findings, save_scan
from app.parsers import CloudFormationParser
from app.scanners import (
    RawScanOutputs,
    ScannerExecutionError,
    compute_severity_counts,
    load_severity_map,
    merge_findings,
    parse_cfn_lint_output,
    parse_checkov_output,
    run_all_scanners,
)
from app.schemas import ScanSummary

ScannerCallable = Callable[[Path], RawScanOutputs]

_parser = CloudFormationParser()


def execute_scan(
    content: str,
    filename: str,
    db_path: str | Path | None = None,
    scanner_fn: ScannerCallable | None = None,
) -> ScanSummary:
    """Parse, scan, merge, and save a CloudFormation template.

    Raises TemplateParseError if the template itself is invalid.
    If any scanner crashes, times out, or returns empty/unreadable output,
    saves and returns a ScanSummary with status='failed' and a clear error.
    """
    parsed = _parser.parse(content, filename=filename)
    scan_id = str(uuid4())
    created_at = datetime.now(timezone.utc)
    suffix = Path(filename).suffix.lower() or ".yaml"
    runner = scanner_fn or run_all_scanners

    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix="cloudguard_",
            suffix=suffix,
            delete=False,
        ) as tmp:
            tmp.write(content)
            temp_path = Path(tmp.name)

        raw_outputs = runner(temp_path)
    except ScannerExecutionError as exc:
        failed_summary = ScanSummary(
            id=scan_id,
            filename=filename,
            iac_type=parsed.iac_type,
            status="failed",
            created_at=created_at,
            resource_count=len(parsed.resources),
            resources=parsed.resources,
            finding_count=0,
            error=str(exc),
        )
        save_scan(failed_summary, raw_template=content, db_path=db_path)
        save_findings(scan_id, [], db_path=db_path)
        return failed_summary
    finally:
        if temp_path is not None and temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass

    severity_map = load_severity_map()
    resource_types_by_id = {
        r.logical_id: r.resource_type for r in parsed.resources
    }

    try:
        checkov_findings = parse_checkov_output(
            raw_outputs.checkov_json,
            scan_id=scan_id,
            severity_map=severity_map,
        )
        cfn_lint_findings = parse_cfn_lint_output(
            raw_outputs.cfn_lint_json,
            scan_id=scan_id,
            severity_map=severity_map,
            resource_types_by_id=resource_types_by_id,
        )
    except Exception as exc:
        failed_summary = ScanSummary(
            id=scan_id,
            filename=filename,
            iac_type=parsed.iac_type,
            status="failed",
            created_at=created_at,
            resource_count=len(parsed.resources),
            resources=parsed.resources,
            finding_count=0,
            error=f"Failed to parse scanner output: {exc}",
        )
        save_scan(failed_summary, raw_template=content, db_path=db_path)
        save_findings(scan_id, [], db_path=db_path)
        return failed_summary

    merged = merge_findings([*checkov_findings, *cfn_lint_findings])
    severity_counts = compute_severity_counts(merged)

    summary = ScanSummary(
        id=scan_id,
        filename=filename,
        iac_type=parsed.iac_type,
        status="completed",
        created_at=created_at,
        resource_count=len(parsed.resources),
        resources=parsed.resources,
        finding_count=len(merged),
        severity_counts=severity_counts,
        error=None,
    )
    save_scan(summary, raw_template=content, db_path=db_path)
    save_findings(scan_id, merged, db_path=db_path)
    return summary
