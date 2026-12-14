"""Markdown and JSON report generator with secret masking."""

from __future__ import annotations

from typing import Any

from app.schemas.contracts import (
    Finding,
    RemediationProposal,
    ReportFormat,
    ReportResponse,
    ScanSummary,
    ValidateRemediationResponse,
)
from app.security import mask_text


def _scrub(value: str | None) -> str | None:
    if value is None:
        return None
    masked, _ = mask_text(value)
    return masked


def _mask_finding_for_report(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "severity": f.severity,
        "finding_kind": f.finding_kind,
        "confirmed": f.confirmed,
        "confidence": f.confidence,
        "category": f.category,
        "rule_ids": f.rule_ids or [f.rule_id],
        "sources": f.sources,
        "resource_id": f.resource_id,
        "resource_type": f.resource_type,
        "line": f.line,
        "title": _scrub(f.title),
        "evidence": _scrub(f.evidence),
        "explanation": _scrub(f.explanation),
        "references": [r.model_dump() for r in f.references],
    }


def build_report(
    scan: ScanSummary,
    findings: list[Finding],
    fmt: ReportFormat = "markdown",
    remediation: RemediationProposal | None = None,
    validation: ValidateRemediationResponse | None = None,
) -> ReportResponse:
    masked_findings = [_mask_finding_for_report(f) for f in findings]
    masked_diff = _scrub(remediation.diff) if remediation else None
    masked_summary = _scrub(remediation.summary) if remediation else None

    if fmt == "json":
        payload: dict[str, Any] = {
            "scan": {
                "id": scan.id,
                "filename": scan.filename,
                "iac_type": scan.iac_type,
                "status": scan.status,
                "created_at": scan.created_at.isoformat(),
                "resource_count": scan.resource_count,
                "finding_count": scan.finding_count,
                "severity_counts": scan.severity_counts.model_dump(),
                "notices": scan.notices,
            },
            "findings": masked_findings,
            "remediation": (
                {
                    "id": remediation.id,
                    "finding_ids": remediation.finding_ids,
                    "summary": masked_summary,
                    "diff": masked_diff,
                    "created_at": remediation.created_at.isoformat(),
                }
                if remediation
                else None
            ),
            "validation": validation.model_dump() if validation else None,
        }
        return ReportResponse(scan_id=scan.id, format="json", content=payload)

    # Markdown report
    lines: list[str] = [
        "# CloudGuard AI Security Report",
        "",
        f"- **Scan ID:** `{scan.id}`",
        f"- **Template:** `{scan.filename}`",
        f"- **IaC Type:** `{scan.iac_type}`",
        f"- **Status:** `{scan.status}`",
        f"- **Resources:** {scan.resource_count}",
        f"- **Findings:** {scan.finding_count}",
        "",
        "## Severity Summary",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | INFO | UNRATED |",
        "| --- | --- | --- | --- | --- | --- |",
        f"| {scan.severity_counts.CRITICAL} | {scan.severity_counts.HIGH} | {scan.severity_counts.MEDIUM} | {scan.severity_counts.LOW} | {scan.severity_counts.INFO} | {scan.severity_counts.UNRATED} |",
        "",
    ]

    if scan.notices:
        lines.append("## Notices")
        lines.append("")
        for n in scan.notices:
            lines.append(f"- {n}")
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not masked_findings:
        lines.append("No security or correctness findings detected.")
        lines.append("")
    else:
        for idx, mf in enumerate(masked_findings, start=1):
            badge = "Confirmed" if mf["confirmed"] else "AI-suggested"
            rules = ", ".join(f"`{r}`" for r in mf["rule_ids"])
            lines.append(
                f"### {idx}. [{mf['severity']}] {mf['title']} ({badge})"
            )
            lines.append(
                f"- **Resource:** `{mf['resource_id'] or 'N/A'}` (`{mf['resource_type'] or 'N/A'}`), Line {mf['line'] or 'N/A'}"
            )
            lines.append(f"- **Category:** `{mf['category']}` ({mf['finding_kind']}) · **Rules:** {rules}")
            if mf["evidence"]:
                lines.append(f"- **Evidence:** `{mf['evidence']}`")
            if mf["explanation"]:
                lines.append(f"- **Explanation:** {mf['explanation']}")
            if mf["references"]:
                refs_md = "; ".join(f"[{r['title']}]({r['url']})" for r in mf["references"])
                lines.append(f"- **AWS Sources:** {refs_md}")
            lines.append("")

    if remediation:
        lines.append("## Latest Remediation Proposal")
        lines.append("")
        lines.append(f"- **Remediation ID:** `{remediation.id}`")
        lines.append(f"- **Target Findings:** {', '.join(f'`{fid}`' for fid in remediation.finding_ids)}")
        if masked_summary:
            lines.append(f"- **Summary & Risks:** {masked_summary}")
        lines.append("")
        if masked_diff:
            lines.append("```diff")
            lines.append(masked_diff.rstrip("\n"))
            lines.append("```")
            lines.append("")

    if validation:
        lines.append("## Remediation Validation")
        lines.append("")
        lines.append(f"- **Valid Syntax:** `{validation.valid_syntax}`")
        lines.append(f"- **Resources Preserved:** `{validation.resources_preserved}`")
        lines.append(f"- **New Security Findings:** `{validation.new_findings_count}`")
        lines.append("")
        for res in validation.results:
            lines.append(f"- `{res.finding_id}` → **{res.status}**: {res.reason}")
        lines.append("")

    content_md = "\n".join(lines).strip() + "\n"
    return ReportResponse(scan_id=scan.id, format="markdown", content=content_md)
