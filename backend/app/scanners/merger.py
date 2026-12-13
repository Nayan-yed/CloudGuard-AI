"""Finding deduplication, merging, and severity counting."""

from __future__ import annotations

from app.schemas.contracts import Finding, FindingSource, Severity, SeverityCounts

_SEVERITY_RANK: dict[Severity, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
    "UNRATED": 0,
}


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """Merge duplicate findings by (resource_id, category, finding_kind).

    Keeps every unique rule_id in rule_ids and every unique source in sources.
    Correctness findings with distinct rule IDs on the same resource stay
    separate if they have different rule IDs? Wait: grouping by
    (resource_id, category, finding_kind) merges same-category duplicates
    while preserving all rule IDs.
    """
    grouped: dict[tuple[str | None, str, str], Finding] = {}
    order: list[tuple[str | None, str, str]] = []

    for finding in findings:
        key = (finding.resource_id, finding.category, finding.finding_kind)
        if key not in grouped:
            initial_rules = list(dict.fromkeys(finding.rule_ids or [finding.rule_id]))
            grouped[key] = finding.model_copy(update={"rule_ids": initial_rules})
            order.append(key)
            continue

        existing = grouped[key]

        merged_sources: list[FindingSource] = list(
            dict.fromkeys([*existing.sources, *finding.sources])
        )
        merged_rule_ids = list(
            dict.fromkeys(
                [
                    *(existing.rule_ids or [existing.rule_id]),
                    *(finding.rule_ids or [finding.rule_id]),
                ]
            )
        )

        # Keep higher severity
        if _SEVERITY_RANK[finding.severity] > _SEVERITY_RANK[existing.severity]:
            severity = finding.severity
            title = finding.title
            primary_rule_id = finding.rule_id
        else:
            severity = existing.severity
            title = existing.title
            primary_rule_id = existing.rule_id

        # Keep earliest non-null line number
        if existing.line is None:
            line = finding.line
        elif finding.line is None:
            line = existing.line
        else:
            line = min(existing.line, finding.line)

        # Merge distinct evidence strings
        evidence_parts: list[str] = []
        for ev in (existing.evidence, finding.evidence):
            if ev and ev not in evidence_parts:
                evidence_parts.append(ev)
        evidence = "; ".join(evidence_parts) if evidence_parts else None

        grouped[key] = existing.model_copy(
            update={
                "sources": merged_sources,
                "confirmed": existing.confirmed or finding.confirmed,
                "rule_id": primary_rule_id,
                "rule_ids": merged_rule_ids,
                "title": title,
                "severity": severity,
                "resource_type": existing.resource_type or finding.resource_type,
                "line": line,
                "evidence": evidence,
            }
        )

    merged = [grouped[k] for k in order]
    merged.sort(
        key=lambda f: (
            0 if f.finding_kind == "security" else 1,
            -_SEVERITY_RANK[f.severity],
            f.resource_id or "",
            f.category,
        )
    )
    return merged


def compute_severity_counts(findings: list[Finding]) -> SeverityCounts:
    counts: dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
        "UNRATED": 0,
    }
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return SeverityCounts(**counts)
