"""Phase 5 evaluation harness for CloudGuard AI.

Runs all templates in samples/expected.json across 4 modes:
  - scanner_only
  - llm_only
  - llm_rag
  - hybrid

Features:
- Uses the exact same LLM_MODEL from .env (no fallback model).
- Paces LLM calls (--delay-seconds) to avoid rate limits.
- Saves raw output incrementally to evaluation/raw_results.json and supports
  resuming (--resume, enabled by default) without repeating completed runs.
- Marks failed LLM/scanner runs (503, 429/quota, timeout, network error) as
  'not_run' instead of 'missed'.
- Compares modes ONLY on samples where all 4 modes completed.
- Reports Original 8 vs. Harder 3 samples separately as well as combined.
- Writes unmatched LLM findings (including clean-file findings) to
  evaluation/review.md for manual judgment instead of auto-counting them.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.db import get_findings
from app.workflows import ScanMode, run_scan_workflow

MODES: list[ScanMode] = ["scanner_only", "llm_only", "llm_rag", "hybrid"]
EXPECTED_PATH = REPO_ROOT / "samples" / "expected.json"
MATCHING_RULES_PATH = REPO_ROOT / "evaluation" / "matching_rules.json"
RAW_RESULTS_PATH = REPO_ROOT / "evaluation" / "raw_results.json"
RESULTS_MD_PATH = REPO_ROOT / "evaluation" / "results.md"
REVIEW_MD_PATH = REPO_ROOT / "evaluation" / "review.md"

# Valid non-target scanner checks tracked separately (not false alarms)
KNOWN_EXTRA_SCANNER_CATEGORIES = {
    "s3_logging",
    "s3_versioning",
    "rds_monitoring",
    "rds_high_availability",
    "rds_iam_auth",
    "secret_management",
    "cfn_correctness",
}


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _save_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _finding_matches_target(
    finding: dict[str, Any],
    target: dict[str, Any],
    rules: dict[str, Any],
) -> bool:
    if finding.get("finding_kind") != "security":
        return False
    if finding.get("resource_id") != target.get("resource_id"):
        return False

    cat = str(target.get("category") or "")
    rule_spec = rules.get("targets", {}).get(cat, {})
    accepted_cats = {c.lower() for c in rule_spec.get("accepted_categories", [cat])}
    accepted_rules = {r.upper() for r in rule_spec.get("accepted_rule_ids", [])}
    keywords = [k.lower() for k in rule_spec.get("problem_keywords", [])]

    f_cat = str(finding.get("category") or "").lower()
    if f_cat in accepted_cats:
        return True

    f_rules = {str(r).upper() for r in (finding.get("rule_ids") or [finding.get("rule_id") or ""])}
    if f_rules & accepted_rules:
        return True

    haystack = " ".join(
        [
            str(finding.get("title") or ""),
            str(finding.get("explanation") or ""),
            f_cat,
        ]
    ).lower()
    return any(kw in haystack for kw in keywords)


def _run_single(
    sample_file: str,
    mode: ScanMode,
    llm_model: str,
) -> dict[str, Any]:
    sample_path = REPO_ROOT / sample_file
    content = sample_path.read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "eval.db"
        t0 = time.perf_counter()
        summary = run_scan_workflow(
            content=content,
            filename=sample_path.name,
            mode=mode,
            db_path=db_path,
        )
        elapsed = round(time.perf_counter() - t0, 3)
        findings = [f.model_dump() for f in get_findings(summary.id, db_path=db_path)]

    llm_failed = mode != "scanner_only" and any(
        "ai analysis unavailable" in n.lower() for n in summary.notices
    )
    scanner_failed = summary.status != "completed"
    run_status = "not_run" if (llm_failed or scanner_failed) else "completed"
    failure_reason = None
    if scanner_failed:
        failure_reason = summary.error or "scanner_failed"
    elif llm_failed:
        failure_reason = next(
            (n for n in summary.notices if "ai analysis unavailable" in n.lower()),
            "llm_failed",
        )

    return {
        "sample": sample_file,
        "mode": mode,
        "status": run_status,
        "failure_reason": failure_reason,
        "llm_model": llm_model if mode != "scanner_only" else None,
        "elapsed_seconds": elapsed,
        "notices": summary.notices,
        "finding_count": len(findings),
        "findings": findings,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def _score_and_write_reports(
    expected_data: dict[str, Any],
    matching_rules: dict[str, Any],
    raw_store: dict[str, Any],
) -> None:
    samples = expected_data["samples"]
    runs: dict[str, dict[str, Any]] = raw_store.get("runs", {})

    # Determine which samples completed across ALL 4 modes
    comparable_files: list[str] = []
    incomplete_files: list[tuple[str, list[str]]] = []
    for s in samples:
        sf = s["file"]
        missing_or_failed = [
            m
            for m in MODES
            if runs.get(f"{sf}::{m}", {}).get("status") != "completed"
        ]
        if not missing_or_failed:
            comparable_files.append(sf)
        else:
            incomplete_files.append((sf, missing_or_failed))

    comparable_set = set(comparable_files)

    def summarize_subset(subset_samples: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        stats: dict[str, dict[str, Any]] = {}
        for mode in MODES:
            correct = 0
            missed = 0
            scanner_false_alarms = 0
            extra_scanner_checks = 0
            unmatched_llm_for_review = 0
            not_run = 0
            times: list[float] = []

            for s in subset_samples:
                sf = s["file"]
                rec = runs.get(f"{sf}::{mode}")
                if not rec or rec.get("status") != "completed":
                    not_run += 1
                    continue
                if sf not in comparable_set:
                    continue

                times.append(float(rec["elapsed_seconds"]))
                findings = rec.get("findings", [])
                matched_finding_ids: set[str] = set()

                for target in s["target_issues"]:
                    hits = [
                        f for f in findings if _finding_matches_target(f, target, matching_rules)
                    ]
                    if hits:
                        correct += 1
                        for h in hits:
                            matched_finding_ids.add(h["id"])
                    else:
                        missed += 1

                for f in findings:
                    if f["id"] in matched_finding_ids:
                        continue
                    is_llm_only = (not f.get("confirmed")) and ("llm" in (f.get("sources") or []))
                    if is_llm_only:
                        unmatched_llm_for_review += 1
                    else:
                        if f.get("finding_kind") == "correctness" or f.get("category") in KNOWN_EXTRA_SCANNER_CATEGORIES:
                            extra_scanner_checks += 1
                        else:
                            scanner_false_alarms += 1

            avg_sec = round(sum(times) / len(times), 2) if times else 0.0
            stats[mode] = {
                "correct": correct,
                "missed": missed,
                "scanner_false_alarms": scanner_false_alarms,
                "extra_scanner_checks": extra_scanner_checks,
                "unmatched_llm_for_review": unmatched_llm_for_review,
                "not_run": not_run,
                "completed_samples": len(times),
                "avg_seconds": avg_sec,
            }
        return stats

    all_stats = summarize_subset(samples)
    orig_samples = [s for s in samples if s.get("suite") == "original"]
    hard_samples = [s for s in samples if s.get("suite") == "harder"]
    orig_stats = summarize_subset(orig_samples)
    hard_stats = summarize_subset(hard_samples)

    # Build evaluation/results.md
    md_lines = [
        "# CloudGuard AI — Phase 5 Evaluation Results",
        "",
        f"- **Model:** `{raw_store.get('llm_model')}`",
        f"- **Total samples in dataset:** {len(samples)} (Original: {len(orig_samples)}, Harder: {len(hard_samples)})",
        f"- **Samples completed across all 4 modes (comparable set):** {len(comparable_files)} / {len(samples)}",
        "- **Note:** Unmatched LLM findings (including any on clean templates) are NOT auto-counted as correct or false alarms; see `evaluation/review.md` for manual review. Valid extra static-scanner checks (logging, versioning, monitoring, Multi-AZ, IAM auth, correctness) are tracked separately.",
        "",
    ]

    if incomplete_files:
        md_lines.append("## Incomplete / Not-Run Samples (Excluded from Cross-Mode Comparison)")
        md_lines.append("")
        for sf, failed_modes in incomplete_files:
            md_lines.append(f"- `{sf}`: not run in {', '.join(f'`{m}`' for m in failed_modes)}")
        md_lines.append("")

    def append_table(title: str, stats: dict[str, dict[str, Any]], total_targets: int) -> None:
        md_lines.append(f"## {title} ({total_targets} target issues)")
        md_lines.append("")
        md_lines.append(
            "| Mode | Correct | Missed | Scanner False Alarms | Unmatched LLM (See review.md) | Extra Scanner Checks | Not Run | Avg. Seconds |"
        )
        md_lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for mode in MODES:
            st = stats[mode]
            md_lines.append(
                f"| `{mode}` | {st['correct']} | {st['missed']} | {st['scanner_false_alarms']} | {st['unmatched_llm_for_review']} | {st['extra_scanner_checks']} | {st['not_run']} | {st['avg_seconds']:.2f}s |"
            )
        md_lines.append("")

    append_table(
        "All Comparable Samples",
        all_stats,
        sum(len(s["target_issues"]) for s in samples if s["file"] in comparable_set),
    )
    append_table(
        "Original 8 Samples",
        orig_stats,
        sum(len(s["target_issues"]) for s in orig_samples if s["file"] in comparable_set),
    )
    append_table(
        "3 Harder Samples",
        hard_stats,
        sum(len(s["target_issues"]) for s in hard_samples if s["file"] in comparable_set),
    )

    # Per-sample target detection matrix
    md_lines.append("## Per-Target Detection Matrix")
    md_lines.append("")
    md_lines.append("| Suite | Sample | Target | `scanner_only` | `llm_only` | `llm_rag` | `hybrid` |")
    md_lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for s in samples:
        sf = s["file"]
        suite = s.get("suite", "original")
        if not s["target_issues"]:
            row_cells = []
            for mode in MODES:
                rec = runs.get(f"{sf}::{mode}")
                if not rec or rec.get("status") != "completed":
                    row_cells.append("not_run")
                else:
                    n_llm = sum(
                        1
                        for f in rec.get("findings", [])
                        if (not f.get("confirmed")) and ("llm" in (f.get("sources") or []))
                    )
                    row_cells.append(f"clean ({n_llm} LLM to review)" if n_llm else "clean")
            md_lines.append(
                f"| {suite} | `{Path(sf).name}` | *(clean)* | " + " | ".join(row_cells) + " |"
            )
            continue

        for target in s["target_issues"]:
            cells = []
            for mode in MODES:
                rec = runs.get(f"{sf}::{mode}")
                if not rec or rec.get("status") != "completed":
                    cells.append("not_run")
                else:
                    hit = any(
                        _finding_matches_target(f, target, matching_rules)
                        for f in rec.get("findings", [])
                    )
                    cells.append("DETECTED" if hit else "MISSED")
            md_lines.append(
                f"| {suite} | `{Path(sf).name}` | `{target['category']}` ({target['resource_id']}) | "
                + " | ".join(cells)
                + " |"
            )

    RESULTS_MD_PATH.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    # Build evaluation/review.md for ALL unmatched LLM findings (including clean templates)
    rev_lines = [
        "# Unmatched LLM Findings for Manual Review",
        "",
        "These AI-suggested findings did not match a pre-defined target in `evaluation/matching_rules.json` (including any AI findings on clean templates). Review each entry manually to classify it as a valid extra insight or a false alarm.",
        "",
    ]
    total_review_items = 0
    for s in samples:
        sf = s["file"]
        for mode in ("llm_only", "llm_rag", "hybrid"):
            rec = runs.get(f"{sf}::{mode}")
            if not rec or rec.get("status") != "completed":
                continue
            findings = rec.get("findings", [])
            matched_ids: set[str] = set()
            for target in s["target_issues"]:
                for f in findings:
                    if _finding_matches_target(f, target, matching_rules):
                        matched_ids.add(f["id"])

            unmatched = [
                f
                for f in findings
                if f["id"] not in matched_ids
                and (not f.get("confirmed"))
                and ("llm" in (f.get("sources") or []))
            ]
            if not unmatched:
                continue

            rev_lines.append(f"## `{Path(sf).name}` ({s['kind']}, `{mode}`)")
            rev_lines.append("")
            for f in unmatched:
                total_review_items += 1
                rev_lines.append(
                    f"- **[{f.get('severity')}] {f.get('title')}** "
                    f"(category: `{f.get('category')}`, resource: `{f.get('resource_id')}`, "
                    f"confidence: `{f.get('confidence')}`)"
                )
                if f.get("evidence"):
                    rev_lines.append(f"  - Evidence: `{f.get('evidence')}`")
                if f.get("explanation"):
                    rev_lines.append(f"  - Explanation: {f.get('explanation')}")
                rev_lines.append("  - Manual judgment: `[ ] Valid extra finding` / `[ ] False alarm`")
            rev_lines.append("")

    if total_review_items == 0:
        rev_lines.append("No unmatched LLM findings were produced across completed runs.")
        rev_lines.append("")

    REVIEW_MD_PATH.write_text("\n".join(rev_lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 5 4-mode evaluation.")
    parser.add_argument(
        "--delay-seconds",
        type=float,
        default=4.0,
        help="Delay between LLM calls to avoid rate limits (default: 4.0s).",
    )
    parser.add_argument(
        "--no-resume",
        action="store_true",
        help="Ignore existing completed runs and re-run everything from scratch.",
    )
    args = parser.parse_args()

    load_dotenv(REPO_ROOT / ".env", override=True)
    llm_model = os.environ.get("LLM_MODEL", "").strip()
    if not llm_model:
        print("ERROR: LLM_MODEL must be set in .env.", file=sys.stderr)
        return 1

    expected_data = _load_json(EXPECTED_PATH)
    matching_rules = _load_json(MATCHING_RULES_PATH)

    if RAW_RESULTS_PATH.is_file() and not args.no_resume:
        raw_store = _load_json(RAW_RESULTS_PATH)
    else:
        raw_store = {"llm_model": llm_model, "runs": {}}

    raw_store["llm_model"] = llm_model
    runs: dict[str, dict[str, Any]] = raw_store.setdefault("runs", {})

    samples = expected_data["samples"]
    total_pairs = len(samples) * len(MODES)
    planned_llm_calls = sum(
        1
        for s in samples
        for m in MODES
        if m != "scanner_only"
        and (
            args.no_resume
            or runs.get(f"{s['file']}::{m}", {}).get("status") != "completed"
        )
    )
    print(
        f"Evaluation plan: {len(samples)} samples x {len(MODES)} modes = {total_pairs} runs "
        f"({planned_llm_calls} LLM calls remaining, model='{llm_model}', delay={args.delay_seconds}s)"
    )

    llm_calls_made = 0
    for s in samples:
        sf = s["file"]
        for mode in MODES:
            key = f"{sf}::{mode}"
            existing = runs.get(key)
            if not args.no_resume and existing and existing.get("status") == "completed":
                print(f"SKIP (completed): {Path(sf).name} [{mode}]")
                continue

            if mode != "scanner_only" and llm_calls_made > 0 and args.delay_seconds > 0:
                time.sleep(args.delay_seconds)

            rec = _run_single(sf, mode, llm_model)
            runs[key] = rec
            if mode != "scanner_only":
                llm_calls_made += 1

            _save_json(RAW_RESULTS_PATH, raw_store)
            print(
                f"RUN: {Path(sf).name} [{mode}] -> status={rec['status']}, "
                f"findings={rec['finding_count']}, time={rec['elapsed_seconds']:.2f}s"
                + (f", reason={rec['failure_reason']}" if rec["failure_reason"] else "")
            )

    _score_and_write_reports(expected_data, matching_rules, raw_store)
    print(f"\nSaved raw outputs to {RAW_RESULTS_PATH}")
    print(f"Saved summary table to {RESULTS_MD_PATH}")
    print(f"Saved unmatched LLM findings for manual review to {REVIEW_MD_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
