"""Parsers converting real Checkov and cfn-lint JSON outputs into Finding objects."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.schemas.contracts import Finding, FindingKind, Severity

SEVERITY_MAP_PATH = Path(__file__).resolve().parent / "severity_map.json"


def load_severity_map(path: Path | None = None) -> dict[str, dict[str, str]]:
    target = path or SEVERITY_MAP_PATH
    return json.loads(target.read_text(encoding="utf-8"))


def _split_checkov_resource(raw_resource: Any) -> tuple[str | None, str | None]:
    if not isinstance(raw_resource, str) or not raw_resource.strip():
        return None, None
    if "." in raw_resource:
        resource_type, resource_id = raw_resource.split(".", 1)
        return resource_id.strip() or None, resource_type.strip() or None
    return raw_resource.strip(), None


def parse_checkov_output(
    raw_json: str,
    scan_id: str,
    severity_map: dict[str, dict[str, str]] | None = None,
) -> list[Finding]:
    smap = severity_map if severity_map is not None else load_severity_map()
    data = json.loads(raw_json)
    reports = data if isinstance(data, list) else [data]

    findings: list[Finding] = []
    for report in reports:
        if not isinstance(report, dict):
            continue
        failed_checks = report.get("results", {}).get("failed_checks", [])
        if not isinstance(failed_checks, list):
            continue

        for item in failed_checks:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("check_id") or "UNKNOWN_CHECKOV")
            mapped = smap.get(rule_id)
            severity: Severity = mapped["severity"] if mapped else "UNRATED"  # type: ignore[assignment]
            category = mapped["category"] if mapped else f"unmapped_{rule_id.lower()}"
            finding_kind: FindingKind = mapped["finding_kind"] if mapped else "security"  # type: ignore[assignment]

            resource_id, resource_type = _split_checkov_resource(item.get("resource"))

            line_range = item.get("file_line_range")
            line: int | None = None
            if isinstance(line_range, list) and line_range and isinstance(line_range[0], int):
                line = line_range[0]

            evaluated_keys = item.get("check_result", {}).get("evaluated_keys")
            evidence: str | None = None
            if isinstance(evaluated_keys, list) and evaluated_keys:
                evidence = ", ".join(str(k) for k in evaluated_keys)

            title = str(item.get("check_name") or f"Checkov rule {rule_id} failed")

            findings.append(
                Finding(
                    id=str(uuid4()),
                    scan_id=scan_id,
                    sources=["checkov"],
                    confirmed=True,
                    rule_id=rule_id,
                    rule_ids=[rule_id],
                    category=category,
                    finding_kind=finding_kind,
                    title=title,
                    severity=severity,
                    resource_id=resource_id,
                    resource_type=resource_type,
                    line=line,
                    evidence=evidence,
                    explanation=None,
                    references=[],
                    confidence="high",
                )
            )

    return findings


def _extract_cfn_lint_resource_id(location: Any) -> str | None:
    if not isinstance(location, dict):
        return None
    path = location.get("Path")
    if isinstance(path, list) and len(path) >= 2 and str(path[0]) == "Resources":
        return str(path[1])
    return None


def parse_cfn_lint_output(
    raw_json: str,
    scan_id: str,
    severity_map: dict[str, dict[str, str]] | None = None,
    resource_types_by_id: dict[str, str] | None = None,
) -> list[Finding]:
    smap = severity_map if severity_map is not None else load_severity_map()
    rtype_lookup = resource_types_by_id or {}
    items = json.loads(raw_json)
    if not isinstance(items, list):
        return []

    findings: list[Finding] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rule = item.get("Rule") if isinstance(item.get("Rule"), dict) else {}
        rule_id = str(rule.get("Id") or "UNKNOWN_CFNLINT")

        mapped = smap.get(rule_id)
        if mapped:
            severity: Severity = mapped["severity"]  # type: ignore[assignment]
            category = mapped["category"]
            finding_kind: FindingKind = mapped["finding_kind"]  # type: ignore[assignment]
        else:
            severity = "UNRATED"
            category = "cfn_correctness"
            finding_kind = "correctness"

        location = item.get("Location") if isinstance(item.get("Location"), dict) else {}
        resource_id = _extract_cfn_lint_resource_id(location)
        resource_type = rtype_lookup.get(resource_id) if resource_id else None

        start = location.get("Start") if isinstance(location.get("Start"), dict) else {}
        raw_line = start.get("LineNumber")
        line = int(raw_line) if isinstance(raw_line, int) else None

        path_parts = location.get("Path")
        evidence = "/".join(str(p) for p in path_parts) if isinstance(path_parts, list) and path_parts else None

        title = str(item.get("Message") or rule.get("ShortDescription") or f"cfn-lint rule {rule_id}")

        findings.append(
            Finding(
                id=str(uuid4()),
                scan_id=scan_id,
                sources=["cfn-lint"],
                confirmed=True,
                rule_id=rule_id,
                rule_ids=[rule_id],
                category=category,
                finding_kind=finding_kind,
                title=title,
                severity=severity,
                resource_id=resource_id,
                resource_type=resource_type,
                line=line,
                evidence=evidence,
                explanation=None,
                references=[],
                confidence="high",
            )
        )

    return findings
