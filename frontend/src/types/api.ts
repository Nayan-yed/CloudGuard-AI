/**
 * Frozen shared API contracts for CloudGuard AI (Phase 0).
 * Must stay in sync with backend/app/schemas/contracts.py.
 * Do not change shared schemas without team/user approval.
 */

export type FindingSource = 'checkov' | 'cfn-lint' | 'llm'

export type FindingKind = 'security' | 'correctness'

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' | 'UNRATED'

export type ConfidenceLevel = 'high' | 'medium' | 'low' | 'needs_review'

export type IacType = 'cloudformation'

export type ScanStatus = 'pending' | 'parsed' | 'scanning' | 'completed' | 'failed'

export type FindingValidationStatus =
  | 'resolved'
  | 'unresolved'
  | 'needs_manual_review'

export type ReportFormat = 'markdown' | 'json'

export interface Reference {
  source_id: string
  title: string
  url: string
}

export interface Finding {
  id: string
  scan_id: string
  sources: FindingSource[]
  confirmed: boolean
  rule_id: string
  rule_ids: string[]
  category: string
  finding_kind: FindingKind
  title: string
  severity: Severity
  resource_id: string | null
  resource_type: string | null
  line: number | null
  evidence: string | null
  explanation: string | null
  references: Reference[]
  confidence: ConfidenceLevel
}

export interface ParsedResource {
  logical_id: string
  resource_type: string
  line: number | null
  references: string[]
}

export interface SeverityCounts {
  CRITICAL: number
  HIGH: number
  MEDIUM: number
  LOW: number
  INFO: number
  UNRATED: number
}

/** Response for POST /api/scans and GET /api/scans/{id} */
export interface ScanSummary {
  id: string
  filename: string
  iac_type: IacType
  status: ScanStatus
  created_at: string
  resource_count: number
  resources: ParsedResource[]
  finding_count: number
  severity_counts: SeverityCounts
  notices?: string[]
  error: string | null
}

/** Response for GET /api/scans/{id}/findings */
export interface FindingsResponse {
  scan_id: string
  findings: Finding[]
}

/** Request for POST /api/scans/{id}/remediate */
export interface RemediationRequest {
  finding_ids: string[]
}

/** Response for POST /api/scans/{id}/remediate */
export interface RemediationProposal {
  id: string
  scan_id: string
  finding_ids: string[]
  proposed_template: string
  diff: string
  summary: string
  created_at: string
}

/** Request for POST /api/scans/{id}/validate-remediation */
export interface ValidateRemediationRequest {
  remediation_id?: string | null
  finding_ids: string[]
  proposed_template: string
}

export interface FindingValidationResult {
  finding_id: string
  status: FindingValidationStatus
  reason: string
}

/** Response for POST /api/scans/{id}/validate-remediation */
export interface ValidateRemediationResponse {
  remediation_id: string | null
  scan_id: string
  valid_syntax: boolean
  resources_preserved: boolean
  new_findings_count: number
  results: FindingValidationResult[]
  new_findings: Finding[]
}

/** Response for GET /api/scans/{id}/report */
export interface ReportResponse {
  scan_id: string
  format: ReportFormat
  content: string | Record<string, unknown>
}
