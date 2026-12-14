"""Remediation validator (FastAPI-independent).

Enforces all 4 resolution rules from docs/BUILD_PLAN.md:
1. Proposed template parses with no new cfn-lint errors.
2. Original scanner check no longer fails for that resource.
3. No original resource was removed or renamed.
4. No new security findings appeared.

AI-only findings (confirmed=False) always return 'needs_manual_review'.
Scanner failures or timeouts during validation are always validation failures,
never 'resolved'.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Callable

from app.parsers import CloudFormationParser, TemplateParseError
from app.scanners import (
    RawScanOutputs,
    ScannerExecutionError,
    load_severity_map,
    merge_findings,
    parse_cfn_lint_output,
    parse_checkov_output,
    run_all_scanners,
)
from app.schemas.contracts import (
    Finding,
    FindingValidationResult,
    ValidateRemediationResponse,
)

ScannerCallable = Callable[[Path], RawScanOutputs]

_parser = CloudFormationParser()


def _extract_cfn_lint_error_keys(raw_cfn_lint_json: str) -> set[tuple[str | None, str]]:
    """Return (resource_id, rule_id) for all cfn-lint Level=='Error' entries."""
    items = json.loads(raw_cfn_lint_json)
    if not isinstance(items, list):
        return set()
    keys: set[tuple[str | None, str]] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        if str(item.get("Level") or "").lower() != "error":
            continue
        rule = item.get("Rule") if isinstance(item.get("Rule"), dict) else {}
        rule_id = str(rule.get("Id") or "UNKNOWN")
        loc = item.get("Location") if isinstance(item.get("Location"), dict) else {}
        path = loc.get("Path")
        res_id = str(path[1]) if isinstance(path, list) and len(path) >= 2 and str(path[0]) == "Resources" else None
        keys.add((res_id, rule_id))
    return keys


def _existing_cfn_lint_error_keys(original_findings: list[Finding]) -> set[tuple[str | None, str]]:
    keys: set[tuple[str | None, str]] = set()
    for f in original_findings:
        if "cfn-lint" in f.sources:
            for rid in f.rule_ids or [f.rule_id]:
                if rid.startswith("E"):
                    keys.add((f.resource_id, rid))
    return keys


def validate_remediation(
    scan_id: str,
    original_template: str,
    proposed_template: str,
    original_findings: list[Finding],
    target_finding_ids: list[str],
    filename: str = "template.yaml",
    remediation_id: str | None = None,
    scanner_fn: ScannerCallable | None = None,
) -> ValidateRemediationResponse:
    """Parse and re-scan proposed_template to verify whether target findings are resolved."""
    orig_parsed = _parser.parse(original_template, filename=filename)
    orig_resource_types = {r.logical_id: r.resource_type for r in orig_parsed.resources}
    orig_resource_ids = set(orig_resource_types.keys())

    findings_by_id = {f.id: f for f in original_findings}
    selected_findings = [
        findings_by_id[fid] for fid in target_finding_ids if fid in findings_by_id
    ]

    # Step 1: Parse proposed template
    try:
        prop_parsed = _parser.parse(proposed_template, filename=filename)
    except TemplateParseError as exc:
        results = [
            FindingValidationResult(
                finding_id=f.id,
                status="needs_manual_review" if not f.confirmed else "unresolved",
                reason=(
                    "AI-suggested finding requires manual review."
                    if not f.confirmed
                    else f"Proposed template failed to parse: {exc.message}"
                ),
            )
            for f in selected_findings
        ]
        return ValidateRemediationResponse(
            remediation_id=remediation_id,
            scan_id=scan_id,
            valid_syntax=False,
            resources_preserved=False,
            new_findings_count=0,
            results=results,
            new_findings=[],
        )

    # Step 2: Check resource preservation (no deleted or renamed resources)
    prop_resource_types = {r.logical_id: r.resource_type for r in prop_parsed.resources}
    prop_resource_ids = set(prop_resource_types.keys())
    missing_resources = sorted(orig_resource_ids - prop_resource_ids)
    changed_types = sorted(
        rid
        for rid in (orig_resource_ids & prop_resource_ids)
        if prop_resource_types[rid] != orig_resource_types[rid]
    )
    resources_preserved = (len(missing_resources) == 0 and len(changed_types) == 0)

    # Step 3: Re-run Checkov and cfn-lint on proposed template
    suffix = Path(filename).suffix.lower() or ".yaml"
    runner = scanner_fn or run_all_scanners
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix="cloudguard_val_",
            suffix=suffix,
            delete=False,
        ) as tmp:
            tmp.write(proposed_template)
            temp_path = Path(tmp.name)

        raw_outputs = runner(temp_path)
    except ScannerExecutionError as exc:
        results = [
            FindingValidationResult(
                finding_id=f.id,
                status="needs_manual_review" if not f.confirmed else "unresolved",
                reason=(
                    "AI-suggested finding requires manual review."
                    if not f.confirmed
                    else f"Validation failed because a scanner errored or timed out: {exc}"
                ),
            )
            for f in selected_findings
        ]
        return ValidateRemediationResponse(
            remediation_id=remediation_id,
            scan_id=scan_id,
            valid_syntax=False,
            resources_preserved=resources_preserved,
            new_findings_count=0,
            results=results,
            new_findings=[],
        )
    finally:
        if temp_path is not None and temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass

    # Step 4: Parse scanner outputs
    severity_map = load_severity_map()
    try:
        ckv_findings = parse_checkov_output(
            raw_outputs.checkov_json,
            scan_id=scan_id,
            severity_map=severity_map,
        )
        lint_findings = parse_cfn_lint_output(
            raw_outputs.cfn_lint_json,
            scan_id=scan_id,
            severity_map=severity_map,
            resource_types_by_id=prop_resource_types,
        )
        new_cfn_error_keys = (
            _extract_cfn_lint_error_keys(raw_outputs.cfn_lint_json)
            - _existing_cfn_lint_error_keys(original_findings)
        )
    except Exception as exc:
        results = [
            FindingValidationResult(
                finding_id=f.id,
                status="needs_manual_review" if not f.confirmed else "unresolved",
                reason=(
                    "AI-suggested finding requires manual review."
                    if not f.confirmed
                    else f"Validation failed while reading scanner output: {exc}"
                ),
            )
            for f in selected_findings
        ]
        return ValidateRemediationResponse(
            remediation_id=remediation_id,
            scan_id=scan_id,
            valid_syntax=False,
            resources_preserved=resources_preserved,
            new_findings_count=0,
            results=results,
            new_findings=[],
        )

    rescanned_merged = merge_findings([*ckv_findings, *lint_findings])
    valid_syntax = len(new_cfn_error_keys) == 0

    # Step 5: Detect any new security findings introduced by the patch
    original_security_keys = {
        (f.resource_id, f.category)
        for f in original_findings
        if f.finding_kind == "security" and f.confirmed
    }
    new_security_findings = [
        f
        for f in rescanned_merged
        if f.finding_kind == "security"
        and (f.resource_id, f.category) not in original_security_keys
    ]
    new_findings_count = len(new_security_findings)

    # Index remaining scanner checks for Rule 2 lookup
    remaining_resource_categories = {
        (f.resource_id, f.category) for f in rescanned_merged
    }
    remaining_resource_rules: set[tuple[str | None, str]] = set()
    for f in rescanned_merged:
        for rid in f.rule_ids or [f.rule_id]:
            remaining_resource_rules.add((f.resource_id, rid))

    # Step 6: Evaluate each selected finding against all 4 rules
    results: list[FindingValidationResult] = []
    for f in selected_findings:
        if not f.confirmed:
            results.append(
                FindingValidationResult(
                    finding_id=f.id,
                    status="needs_manual_review",
                    reason="AI-suggested finding cannot be automatically verified by static rules; review the diff manually.",
                )
            )
            continue

        failures: list[str] = []
        if not valid_syntax:
            err_list = ", ".join(
                f"{rid or 'template'}:{rule}" for rid, rule in sorted(new_cfn_error_keys)
            )
            failures.append(f"New cfn-lint error(s) introduced: {err_list}")

        if not resources_preserved:
            details: list[str] = []
            if missing_resources:
                details.append(f"removed/renamed: {', '.join(missing_resources)}")
            if changed_types:
                details.append(f"changed type: {', '.join(changed_types)}")
            failures.append(f"Resources were not preserved ({'; '.join(details)})")

        if new_findings_count > 0:
            new_cats = ", ".join(
                f"{nf.resource_id}:{nf.category}" for nf in new_security_findings
            )
            failures.append(f"New security finding(s) introduced: {new_cats}")

        target_rules = f.rule_ids or [f.rule_id]
        still_failing_rules = [
            rid for rid in target_rules if (f.resource_id, rid) in remaining_resource_rules
        ]
        still_failing_cat = (f.resource_id, f.category) in remaining_resource_categories
        if still_failing_rules or still_failing_cat:
            rule_txt = ", ".join(still_failing_rules) if still_failing_rules else f.category
            failures.append(f"Original check still fails on {f.resource_id} ({rule_txt})")

        if not failures:
            results.append(
                FindingValidationResult(
                    finding_id=f.id,
                    status="resolved",
                    reason="Verified: valid syntax, original check cleared, all resources preserved, and no new security findings.",
                )
            )
        else:
            results.append(
                FindingValidationResult(
                    finding_id=f.id,
                    status="unresolved",
                    reason="; ".join(failures) + ".",
                )
            )

    return ValidateRemediationResponse(
        remediation_id=remediation_id,
        scan_id=scan_id,
        valid_syntax=valid_syntax,
        resources_preserved=resources_preserved,
        new_findings_count=new_findings_count,
        results=results,
        new_findings=new_security_findings,
    )
