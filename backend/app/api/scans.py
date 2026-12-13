"""Upload and scan API endpoints (Phase 1: upload, validate, parse, persist)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, File, HTTPException, UploadFile, status
from fastapi.responses import PlainTextResponse

from app.db import get_findings, get_scan, save_scan
from app.parsers import CloudFormationParser, TemplateParseError
from app.schemas import FindingsResponse, ScanSummary

router = APIRouter(prefix="/api", tags=["scans"])

MAX_UPLOAD_BYTES = 1_048_576  # 1 MB
ALLOWED_EXTENSIONS = {".yaml", ".yml", ".json"}
SAMPLES_DIR = Path(__file__).resolve().parents[3] / "samples"

_parser = CloudFormationParser()


@router.post("/scans", response_model=ScanSummary, status_code=status.HTTP_201_CREATED)
async def create_scan(file: UploadFile = File(...)) -> ScanSummary:
    raw_name = file.filename or ""
    safe_name = Path(raw_name).name
    ext = Path(safe_name).suffix.lower()

    if not safe_name or ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Please upload a .yaml, .yml, or .json CloudFormation template.",
        )

    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Uploaded file exceeds the 1 MB maximum size limit.",
        )

    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must be valid UTF-8 text.",
        ) from exc

    try:
        parsed = _parser.parse(content, filename=safe_name)
    except TemplateParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=exc.message,
        ) from exc

    summary = ScanSummary(
        id=str(uuid4()),
        filename=safe_name,
        iac_type=parsed.iac_type,
        status="parsed",
        created_at=datetime.now(timezone.utc),
        resource_count=len(parsed.resources),
        resources=parsed.resources,
    )
    save_scan(summary, raw_template=content)
    return summary


@router.get("/scans/{scan_id}", response_model=ScanSummary)
def read_scan(scan_id: str) -> ScanSummary:
    scan = get_scan(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    return scan


@router.get("/scans/{scan_id}/findings", response_model=FindingsResponse)
def read_scan_findings(scan_id: str) -> FindingsResponse:
    scan = get_scan(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    return FindingsResponse(scan_id=scan_id, findings=get_findings(scan_id))


@router.get("/samples/{sample_name}", response_class=PlainTextResponse)
def read_sample_template(sample_name: str) -> PlainTextResponse:
    if Path(sample_name).name != sample_name or Path(sample_name).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid sample template name.",
        )

    samples_root = SAMPLES_DIR.resolve()
    target = (samples_root / sample_name).resolve()
    if target.parent != samples_root or not target.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Sample template '{sample_name}' not found.",
        )

    return PlainTextResponse(target.read_text(encoding="utf-8"), media_type="text/yaml")
