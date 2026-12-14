"""FastAPI-independent scan orchestration service (delegates to LangGraph workflow)."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from app.llm import LLMAdapter
from app.retrieval import GuidanceRetriever
from app.scanners import RawScanOutputs, run_all_scanners
from app.schemas import ScanSummary
from app.workflows import ScanMode, run_scan_workflow

ScannerCallable = Callable[[Path], RawScanOutputs]


def execute_scan(
    content: str,
    filename: str,
    mode: ScanMode = "hybrid",
    db_path: str | Path | None = None,
    scanner_fn: ScannerCallable | None = None,
    retriever: GuidanceRetriever | None = None,
    llm_adapter: LLMAdapter | None = None,
) -> ScanSummary:
    """Parse, scan, retrieve guidance, analyze with LLM, and persist in SQLite."""
    return run_scan_workflow(
        content=content,
        filename=filename,
        mode=mode,
        db_path=db_path,
        scanner_fn=scanner_fn or run_all_scanners,
        retriever=retriever,
        llm_adapter=llm_adapter,
    )
