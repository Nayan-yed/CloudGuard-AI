"""Upload and scan API endpoints (Phase 1 upload/parse + Phase 2 scanning)."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, File, HTTPException, Query, UploadFile, status
from fastapi.responses import PlainTextResponse

from app.db import (
    get_findings,
    get_latest_remediation,
    get_raw_template,
    get_scan,
    save_remediation,
    update_remediation_validation,
)
from app.parsers import TemplateParseError
from app.remediation import (
    RemediationError,
    build_report,
    propose_remediation,
    validate_remediation,
)
from app.schemas import (
    FindingsResponse,
    RemediationProposal,
    RemediationRequest,
    ReportFormat,
    ReportResponse,
    ScanSummary,
    ValidateRemediationRequest,
    ValidateRemediationResponse,
)
from app.services import execute_scan

router = APIRouter(prefix="/api", tags=["scans"])

MAX_UPLOAD_BYTES = 1_048_576  # 1 MB
ALLOWED_EXTENSIONS = {".yaml", ".yml", ".json"}
SAMPLES_DIR = Path(__file__).resolve().parents[3] / "samples"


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
        return execute_scan(content=content, filename=safe_name)
    except TemplateParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=exc.message,
        ) from exc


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


@router.post(
    "/scans/{scan_id}/remediate",
    response_model=RemediationProposal,
    status_code=status.HTTP_201_CREATED,
)
def remediate_scan(scan_id: str, body: RemediationRequest) -> RemediationProposal:
    scan = get_scan(scan_id)
    raw_template = get_raw_template(scan_id)
    if scan is None or raw_template is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )

    findings = get_findings(scan_id)
    try:
        proposal = propose_remediation(
            scan_id=scan_id,
            raw_template=raw_template,
            all_findings=findings,
            finding_ids=body.finding_ids,
            filename=scan.filename,
        )
    except RemediationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    save_remediation(proposal)
    return proposal


@router.post(
    "/scans/{scan_id}/validate-remediation",
    response_model=ValidateRemediationResponse,
)
def validate_scan_remediation(
    scan_id: str,
    body: ValidateRemediationRequest,
) -> ValidateRemediationResponse:
    scan = get_scan(scan_id)
    raw_template = get_raw_template(scan_id)
    if scan is None or raw_template is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )

    findings = get_findings(scan_id)
    result = validate_remediation(
        scan_id=scan_id,
        original_template=raw_template,
        proposed_template=body.proposed_template,
        original_findings=findings,
        target_finding_ids=body.finding_ids,
        filename=scan.filename,
        remediation_id=body.remediation_id,
    )
    if body.remediation_id:
        update_remediation_validation(body.remediation_id, result)
    return result


@router.get("/scans/{scan_id}/report", response_model=ReportResponse)
def export_scan_report(
    scan_id: str,
    format: ReportFormat = Query(default="markdown"),
) -> ReportResponse:
    scan = get_scan(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    findings = get_findings(scan_id)
    remediation, validation = get_latest_remediation(scan_id)
    return build_report(
        scan=scan,
        findings=findings,
        fmt=format,
        remediation=remediation,
        validation=validation,
    )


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
