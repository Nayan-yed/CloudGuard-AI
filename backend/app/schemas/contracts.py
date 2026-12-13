"""Frozen shared data contracts for CloudGuard AI (Phase 0).

Do not modify these schemas without team/user approval.
Scan logic and schemas must remain independent of FastAPI.
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

FindingSource = Literal["checkov", "cfn-lint", "llm"]
FindingKind = Literal["security", "correctness"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNRATED"]
ConfidenceLevel = Literal["high", "medium", "low", "needs_review"]
IacType = Literal["cloudformation"]
ScanStatus = Literal["pending", "parsed", "scanning", "completed", "failed"]
FindingValidationStatus = Literal["resolved", "unresolved", "needs_manual_review"]
ReportFormat = Literal["markdown", "json"]


class Reference(BaseModel):
    source_id: str
    title: str
    url: str


class Finding(BaseModel):
    id: str
    scan_id: str
    sources: list[FindingSource] = Field(min_length=1)
    confirmed: bool
    rule_id: str
    rule_ids: list[str] = Field(default_factory=list)
    category: str
    finding_kind: FindingKind = "security"
    title: str
    severity: Severity
    resource_id: str | None = None
    resource_type: str | None = None
    line: int | None = None
    evidence: str | None = None
    explanation: str | None = None
    references: list[Reference] = Field(default_factory=list)
    confidence: ConfidenceLevel = "high"


class ParsedResource(BaseModel):
    logical_id: str
    resource_type: str
    line: int | None = None
    references: list[str] = Field(default_factory=list)


class SeverityCounts(BaseModel):
    CRITICAL: int = 0
    HIGH: int = 0
    MEDIUM: int = 0
    LOW: int = 0
    INFO: int = 0
    UNRATED: int = 0


class ScanSummary(BaseModel):
    id: str
    filename: str
    iac_type: IacType = "cloudformation"
    status: ScanStatus
    created_at: datetime
    resource_count: int = 0
    resources: list[ParsedResource] = Field(default_factory=list)
    finding_count: int = 0
    severity_counts: SeverityCounts = Field(default_factory=SeverityCounts)
    notices: list[str] = Field(default_factory=list)
    error: str | None = None


class FindingsResponse(BaseModel):
    scan_id: str
    findings: list[Finding] = Field(default_factory=list)


class RemediationRequest(BaseModel):
    finding_ids: list[str] = Field(min_length=1)


class RemediationProposal(BaseModel):
    id: str
    scan_id: str
    finding_ids: list[str] = Field(min_length=1)
    proposed_template: str
    diff: str
    summary: str
    created_at: datetime


class ValidateRemediationRequest(BaseModel):
    remediation_id: str | None = None
    finding_ids: list[str] = Field(min_length=1)
    proposed_template: str


class FindingValidationResult(BaseModel):
    finding_id: str
    status: FindingValidationStatus
    reason: str


class ValidateRemediationResponse(BaseModel):
    remediation_id: str | None = None
    scan_id: str
    valid_syntax: bool
    resources_preserved: bool
    new_findings_count: int = 0
    results: list[FindingValidationResult] = Field(default_factory=list)
    new_findings: list[Finding] = Field(default_factory=list)


class ReportResponse(BaseModel):
    scan_id: str
    format: ReportFormat
    content: str | dict[str, Any]
