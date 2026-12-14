"""LangGraph scan workflow (FastAPI-independent).

Supports 4 modes for Phase 5 evaluation and Phase 3 hybrid operation:
- scanner_only: parse -> run_scanners -> merge -> save
- llm_only:     parse -> llm_analyze (no scanners, no retrieval) -> save
- llm_rag:      parse -> retrieve_by_resource_type -> llm_analyze (no scanners) -> save
- hybrid:       parse -> run_scanners -> retrieve -> llm_analyze -> save (default)
"""

from __future__ import annotations

import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Literal, TypedDict
from uuid import uuid4

from langgraph.graph import END, START, StateGraph

from app.db import save_findings, save_scan
from app.llm import HostedLLMAdapter, LLMAdapter, analyze_with_llm
from app.parsers import CloudFormationParser
from app.retrieval import GuidanceDocument, GuidanceRetriever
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
from app.schemas import Finding, ParsedResource, ScanSummary

ScanMode = Literal["scanner_only", "llm_only", "llm_rag", "hybrid"]
ScannerCallable = Callable[[Path], RawScanOutputs]

_parser = CloudFormationParser()


class ScanGraphState(TypedDict, total=False):
    scan_id: str
    filename: str
    content: str
    mode: ScanMode
    iac_type: str
    resources: list[ParsedResource]
    scanner_findings: list[Finding]
    retrieved_docs: list[GuidanceDocument]
    final_findings: list[Finding]
    notices: list[str]
    failed: bool
    error: str | None
    used_qdrant: bool
    used_fallback: bool
    llm_succeeded: bool
    llm_error_hint: str | None
    summary: ScanSummary


def run_scan_workflow(
    content: str,
    filename: str,
    mode: ScanMode = "hybrid",
    db_path: str | Path | None = None,
    scanner_fn: ScannerCallable | None = None,
    retriever: GuidanceRetriever | None = None,
    llm_adapter: LLMAdapter | None = None,
) -> ScanSummary:
    """Execute the LangGraph scan workflow and persist scan + findings in SQLite.

    Raises TemplateParseError if the template itself fails CloudFormation parsing.
    """
    # Validate and parse up-front so invalid uploads raise TemplateParseError directly
    parsed = _parser.parse(content, filename=filename)
    scan_id = str(uuid4())
    created_at = datetime.now(timezone.utc)
    suffix = Path(filename).suffix.lower() or ".yaml"

    active_scanner = scanner_fn or run_all_scanners
    active_retriever = retriever or GuidanceRetriever()
    active_llm = llm_adapter or HostedLLMAdapter()

    def node_run_scanners(state: ScanGraphState) -> ScanGraphState:
        if state["mode"] in ("llm_only", "llm_rag"):
            return {"scanner_findings": [], "failed": False, "error": None}

        # Pre-warm FastEmbed in background while scanners run so retrieval adds <1s
        if state["mode"] == "hybrid" and active_retriever.qdrant_url and active_retriever.qdrant_api_key:
            from app.retrieval.retriever import get_embedder

            threading.Thread(target=get_embedder, daemon=True).start()

        temp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                prefix="cloudguard_",
                suffix=suffix,
                delete=False,
            ) as tmp:
                tmp.write(state["content"])
                temp_path = Path(tmp.name)

            raw_outputs = active_scanner(temp_path)
        except ScannerExecutionError as exc:
            return {"scanner_findings": [], "failed": True, "error": str(exc)}
        finally:
            if temp_path is not None and temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass

        severity_map = load_severity_map()
        resource_types_by_id = {
            r.logical_id: r.resource_type for r in state["resources"]
        }
        try:
            ckv = parse_checkov_output(
                raw_outputs.checkov_json,
                scan_id=state["scan_id"],
                severity_map=severity_map,
            )
            lint = parse_cfn_lint_output(
                raw_outputs.cfn_lint_json,
                scan_id=state["scan_id"],
                severity_map=severity_map,
                resource_types_by_id=resource_types_by_id,
            )
        except Exception as exc:
            return {
                "scanner_findings": [],
                "failed": True,
                "error": f"Failed to parse scanner output: {exc}",
            }

        merged = merge_findings([*ckv, *lint])
        return {"scanner_findings": merged, "failed": False, "error": None}

    def node_retrieve(state: ScanGraphState) -> ScanGraphState:
        if state.get("failed") or state["mode"] in ("scanner_only", "llm_only"):
            return {"retrieved_docs": [], "used_qdrant": False, "used_fallback": False}

        # In llm_rag mode, NEVER pass scanner findings; retrieve by resource type
        findings_for_query = (
            [] if state["mode"] == "llm_rag" else state.get("scanner_findings", [])
        )
        res = active_retriever.retrieve_for_scan(
            findings=findings_for_query,
            resources=state["resources"],
            top_k_per_query=4,
        )
        notices = list(state.get("notices", []))
        if res.notice:
            notices.append(res.notice)
        return {
            "retrieved_docs": res.documents,
            "used_qdrant": res.used_qdrant,
            "used_fallback": res.used_fallback,
            "notices": notices,
        }

    def node_analyze_llm(state: ScanGraphState) -> ScanGraphState:
        if state.get("failed"):
            return {"final_findings": [], "llm_succeeded": False}

        if state["mode"] == "scanner_only":
            return {
                "final_findings": state.get("scanner_findings", []),
                "llm_succeeded": False,
            }

        include_scanner = state["mode"] == "hybrid"
        scanner_input = state.get("scanner_findings", []) if include_scanner else []

        llm_res = analyze_with_llm(
            scan_id=state["scan_id"],
            raw_template=state["content"],
            scanner_findings=scanner_input,
            retrieved_docs=state.get("retrieved_docs", []),
            adapter=active_llm,
            include_scanner_findings=include_scanner,
        )
        notices = list(state.get("notices", []))
        if llm_res.notice:
            notices.append(llm_res.notice)
        return {
            "final_findings": llm_res.findings,
            "notices": notices,
            "llm_succeeded": llm_res.llm_succeeded,
            "llm_error_hint": llm_res.llm_error_hint,
        }

    def node_persist(state: ScanGraphState) -> ScanGraphState:
        if state.get("failed"):
            summary = ScanSummary(
                id=state["scan_id"],
                filename=state["filename"],
                iac_type=parsed.iac_type,
                status="failed",
                created_at=created_at,
                resource_count=len(state["resources"]),
                resources=state["resources"],
                finding_count=0,
                notices=state.get("notices", []),
                error=state.get("error"),
            )
            save_scan(summary, raw_template=state["content"], db_path=db_path)
            save_findings(state["scan_id"], [], db_path=db_path)
            return {"summary": summary}

        final_findings = state.get("final_findings", [])
        severity_counts = compute_severity_counts(final_findings)
        summary = ScanSummary(
            id=state["scan_id"],
            filename=state["filename"],
            iac_type=parsed.iac_type,
            status="completed",
            created_at=created_at,
            resource_count=len(state["resources"]),
            resources=state["resources"],
            finding_count=len(final_findings),
            severity_counts=severity_counts,
            notices=state.get("notices", []),
            error=None,
        )
        save_scan(summary, raw_template=state["content"], db_path=db_path)
        save_findings(state["scan_id"], final_findings, db_path=db_path)
        return {"summary": summary}

    graph = StateGraph(ScanGraphState)
    graph.add_node("run_scanners", node_run_scanners)
    graph.add_node("retrieve", node_retrieve)
    graph.add_node("analyze_llm", node_analyze_llm)
    graph.add_node("persist", node_persist)

    graph.add_edge(START, "run_scanners")
    graph.add_edge("run_scanners", "retrieve")
    graph.add_edge("retrieve", "analyze_llm")
    graph.add_edge("analyze_llm", "persist")
    graph.add_edge("persist", END)

    app_graph = graph.compile()
    final_state = app_graph.invoke(
        {
            "scan_id": scan_id,
            "filename": filename,
            "content": content,
            "mode": mode,
            "iac_type": parsed.iac_type,
            "resources": parsed.resources,
            "notices": [],
            "failed": False,
            "error": None,
        }
    )
    return final_state["summary"]
