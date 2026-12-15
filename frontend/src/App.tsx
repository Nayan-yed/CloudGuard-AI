import { Fragment, useMemo, useRef, useState } from 'react'
import type { ChangeEvent, DragEvent } from 'react'
import {
  API_BASE_URL,
  ApiError,
  fetchReport,
  fetchSampleFile,
  getFindings,
  proposeRemediation,
  uploadTemplate,
  validateRemediation,
} from './api/client'
import type {
  Finding,
  FindingKind,
  FindingSource,
  RemediationProposal,
  ReportFormat,
  ScanSummary,
  Severity,
  ValidateRemediationResponse,
} from './types/api'
import './App.css'

const MAX_FILE_BYTES = 1_048_576

const SEVERITIES: Severity[] = [
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'INFO',
  'UNRATED',
]

const SAMPLE_TEMPLATES = [
  { name: 'vuln_public_s3.yaml', label: 'Public S3 Bucket' },
  { name: 'vuln_unencrypted_ebs.yaml', label: 'Unencrypted EBS' },
  { name: 'vuln_rds_unencrypted_public.yaml', label: 'Public & Unencrypted RDS' },
  { name: 'vuln_wildcard_iam.yaml', label: 'Wildcard IAM' },
  { name: 'vuln_open_ssh.yaml', label: 'Open SSH' },
  { name: 'vuln_hardcoded_password.yaml', label: 'Hardcoded Password' },
  { name: 'clean_s3_private.yaml', label: 'Clean S3' },
  { name: 'clean_sg_iam.yaml', label: 'Clean SG & IAM' },
]

const CATEGORY_TITLES: Record<string, string> = {
  s3_public_access: 'S3 bucket allows public access',
  ebs_encryption: 'EBS volume is not encrypted at rest',
  rds_public_access: 'RDS database is publicly accessible',
  rds_encryption: 'RDS database storage is not encrypted',
  iam_wildcard: 'IAM policy grants wildcard permissions',
  network_open_ssh: 'Security group allows SSH (port 22) from anywhere',
  hardcoded_secret: 'Hard-coded password found in template',
  secret_management: 'Use dynamic references instead of parameters for secrets',
  s3_logging: 'S3 bucket access logging is not enabled',
  s3_versioning: 'S3 bucket versioning is not enabled',
  rds_monitoring: 'RDS enhanced monitoring is not enabled',
  rds_high_availability: 'RDS Multi-AZ deployment is not enabled',
  rds_iam_auth: 'RDS IAM database authentication is not enabled',
  iam_privilege_escalation: 'IAM role allows PassRole privilege escalation',
  iam_public_trust_policy: 'IAM role trust policy allows public AssumeRole',
  network_open_database: 'Security group exposes database port 5432 to anywhere',
  cfn_correctness: 'CloudFormation template correctness check',
}

function getDisplayTitle(finding: Finding): string {
  const plain = CATEGORY_TITLES[finding.category]
  if (plain) {
    return plain
  }
  return finding.title
}

function App() {
  const [scan, setScan] = useState<ScanSummary | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({})
  const [error, setError] = useState<string | null>(null)
  const [isScanning, setIsScanning] = useState(false)
  const [activeFileLabel, setActiveFileLabel] = useState<string | null>(null)
  const [isDragging, setIsDragging] = useState(false)
  const [showUploadPanel, setShowUploadPanel] = useState(true)
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL')
  const [kindFilter, setKindFilter] = useState<FindingKind | 'ALL'>('ALL')
  const [sourceFilter, setSourceFilter] = useState<FindingSource | 'ALL'>('ALL')

  // Phase 4 remediation, validation, approval, and report export state
  const [selectedFindingIds, setSelectedFindingIds] = useState<string[]>([])
  const [proposal, setProposal] = useState<RemediationProposal | null>(null)
  const [validation, setValidation] = useState<ValidateRemediationResponse | null>(null)
  const [approvedDownload, setApprovedDownload] = useState(false)
  const [isRemediating, setIsRemediating] = useState(false)
  const [isValidating, setIsValidating] = useState(false)
  const [isExporting, setIsExporting] = useState(false)
  const [remediationError, setRemediationError] = useState<string | null>(null)

  const fileInputRef = useRef<HTMLInputElement | null>(null)

  function clearRemediationState() {
    setSelectedFindingIds([])
    setProposal(null)
    setValidation(null)
    setApprovedDownload(false)
    setRemediationError(null)
  }

  function resetFilters() {
    setSeverityFilter('ALL')
    setKindFilter('ALL')
    setSourceFilter('ALL')
  }

  function handleScanAnother() {
    setScan(null)
    setFindings([])
    setExpandedIds({})
    setError(null)
    clearRemediationState()
    resetFilters()
    setShowUploadPanel(true)
  }

  function toggleFindingSelection(findingId: string) {
    setSelectedFindingIds((prev) =>
      prev.includes(findingId) ? prev.filter((id) => id !== findingId) : [...prev, findingId],
    )
  }

  async function handleProposeFix() {
    if (!scan || selectedFindingIds.length === 0) return
    setRemediationError(null)
    // Changing/regenerating proposal clears any prior validation and approval
    setValidation(null)
    setApprovedDownload(false)
    setIsRemediating(true)
    try {
      const result = await proposeRemediation(scan.id, selectedFindingIds)
      setProposal(result)
    } catch (err) {
      setProposal(null)
      if (err instanceof ApiError) {
        setRemediationError(err.message)
      } else if (err instanceof Error) {
        setRemediationError(`Could not generate fix (${err.message}).`)
      } else {
        setRemediationError('Could not generate remediation proposal.')
      }
    } finally {
      setIsRemediating(false)
    }
  }

  async function handleValidateFix() {
    if (!scan || !proposal) return
    setRemediationError(null)
    setApprovedDownload(false)
    setIsValidating(true)
    try {
      const result = await validateRemediation(scan.id, {
        remediation_id: proposal.id,
        finding_ids: proposal.finding_ids,
        proposed_template: proposal.proposed_template,
      })
      setValidation(result)
    } catch (err) {
      setValidation(null)
      if (err instanceof ApiError) {
        setRemediationError(err.message)
      } else if (err instanceof Error) {
        setRemediationError(`Could not validate fix (${err.message}).`)
      } else {
        setRemediationError('Could not validate proposed remediation.')
      }
    } finally {
      setIsValidating(false)
    }
  }

  function triggerDownload(filename: string, content: string, mimeType: string) {
    const blob = new Blob([content], { type: mimeType })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
  }

  function handleDownloadPatchedTemplate() {
    if (!scan || !proposal || !validation || !approvedDownload) return
    const dotIdx = scan.filename.lastIndexOf('.')
    const patchedName =
      dotIdx > 0
        ? `${scan.filename.slice(0, dotIdx)}.patched${scan.filename.slice(dotIdx)}`
        : `${scan.filename}.patched.yaml`
    triggerDownload(patchedName, proposal.proposed_template, 'text/yaml;charset=utf-8')
  }

  async function handleExportReport(format: ReportFormat) {
    if (!scan) return
    setRemediationError(null)
    setIsExporting(true)
    try {
      const report = await fetchReport(scan.id, format)
      if (format === 'json') {
        const text =
          typeof report.content === 'string'
            ? report.content
            : JSON.stringify(report.content, null, 2)
        triggerDownload(`cloudguard-report-${scan.id.slice(0, 8)}.json`, text, 'application/json')
      } else {
        const text =
          typeof report.content === 'string'
            ? report.content
            : JSON.stringify(report.content, null, 2)
        triggerDownload(`cloudguard-report-${scan.id.slice(0, 8)}.md`, text, 'text/markdown')
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setRemediationError(err.message)
      } else if (err instanceof Error) {
        setRemediationError(`Could not export report (${err.message}).`)
      }
    } finally {
      setIsExporting(false)
    }
  }

  function toggleDetails(findingId: string) {
    setExpandedIds((prev) => ({ ...prev, [findingId]: !prev[findingId] }))
  }

  async function runUploadAndFetch(file: File) {
    setError(null)
    setExpandedIds({})
    clearRemediationState()
    resetFilters()

    if (file.size > MAX_FILE_BYTES) {
      setError('Uploaded file exceeds the 1 MB maximum size limit.')
      return
    }

    setIsScanning(true)
    setActiveFileLabel(file.name)
    try {
      const result = await uploadTemplate(file)
      setScan(result)
      setShowUploadPanel(false)
      if (result.status === 'completed') {
        const findingsResp = await getFindings(result.id)
        setFindings(findingsResp.findings)
      } else {
        setFindings([])
      }
    } catch (err) {
      setScan(null)
      setFindings([])
      setShowUploadPanel(true)
      if (err instanceof ApiError) {
        setError(err.message)
      } else if (err instanceof Error) {
        setError(
          `Could not reach backend API (${err.message}). Make sure uvicorn is running on ${API_BASE_URL}.`,
        )
      } else {
        setError('An unexpected error occurred while scanning the template.')
      }
    } finally {
      setIsScanning(false)
      setActiveFileLabel(null)
      if (fileInputRef.current) {
        fileInputRef.current.value = ''
      }
    }
  }

  function onFileInputChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    if (file) {
      void runUploadAndFetch(file)
    }
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault()
    setIsDragging(false)
    const file = event.dataTransfer.files?.[0]
    if (file) {
      void runUploadAndFetch(file)
    }
  }

  async function handleUseSample(sampleName: string) {
    setError(null)
    setExpandedIds({})
    clearRemediationState()
    resetFilters()
    setIsScanning(true)
    setActiveFileLabel(sampleName)
    try {
      const sampleFile = await fetchSampleFile(sampleName)
      const result = await uploadTemplate(sampleFile)
      setScan(result)
      setShowUploadPanel(false)
      if (result.status === 'completed') {
        const findingsResp = await getFindings(result.id)
        setFindings(findingsResp.findings)
      } else {
        setFindings([])
      }
    } catch (err) {
      setScan(null)
      setFindings([])
      setShowUploadPanel(true)
      if (err instanceof ApiError) {
        setError(err.message)
      } else if (err instanceof Error) {
        setError(`Could not scan sample template (${err.message}).`)
      } else {
        setError('Could not scan sample template.')
      }
    } finally {
      setIsScanning(false)
      setActiveFileLabel(null)
    }
  }

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false
      if (kindFilter !== 'ALL' && f.finding_kind !== kindFilter) return false
      if (sourceFilter !== 'ALL' && !f.sources.includes(sourceFilter)) return false
      return true
    })
  }, [findings, severityFilter, kindFilter, sourceFilter])

  const securityCount = useMemo(
    () => findings.filter((f) => f.finding_kind === 'security').length,
    [findings],
  )
  const correctnessCount = useMemo(
    () => findings.filter((f) => f.finding_kind === 'correctness').length,
    [findings],
  )

  const beforeAfterSeverity = useMemo(() => {
    if (!scan || !validation) return null
    const before: Record<Severity, number> = { ...scan.severity_counts }
    const after: Record<Severity, number> = { ...scan.severity_counts }
    const resolvedIds = new Set(
      validation.results.filter((r) => r.status === 'resolved').map((r) => r.finding_id),
    )
    for (const f of findings) {
      if (resolvedIds.has(f.id)) {
        after[f.severity] = Math.max(0, after[f.severity] - 1)
      }
    }
    for (const nf of validation.new_findings) {
      after[nf.severity] = (after[nf.severity] || 0) + 1
    }
    const beforeTotal = SEVERITIES.reduce((acc, s) => acc + before[s], 0)
    const afterTotal = SEVERITIES.reduce((acc, s) => acc + after[s], 0)
    return { before, after, beforeTotal, afterTotal }
  }, [scan, findings, validation])

  return (
    <div className="cg-shell">
      <header className="cg-header">
        <div className="cg-header-inner">
          <div className="cg-brand">
            <span className="cg-brand-mark" aria-hidden="true">
              CG
            </span>
            <div>
              <h1 className="cg-title">CloudGuard AI</h1>
              <p className="cg-subtitle">
                AWS CloudFormation static security analysis with Checkov and cfn-lint
              </p>
            </div>
          </div>
          {scan && (
            <div className="cg-header-actions">
              <button
                type="button"
                className="cg-btn cg-btn-secondary"
                onClick={() => setShowUploadPanel((prev) => !prev)}
                disabled={isScanning}
              >
                {showUploadPanel ? 'Hide upload' : 'Switch template'}
              </button>
              <button
                type="button"
                className="cg-btn cg-btn-primary"
                onClick={handleScanAnother}
                disabled={isScanning}
              >
                Scan another file
              </button>
            </div>
          )}
        </div>
      </header>

      <main className="cg-main">
        {/* Hidden shared file input */}
        <input
          ref={fileInputRef}
          id="template-upload"
          type="file"
          accept=".yaml,.yml,.json"
          onChange={onFileInputChange}
          disabled={isScanning}
          className="cg-sr-only"
        />

        {/* Compact bar shown above findings after a scan completes */}
        {scan && !showUploadPanel && (
          <section className="cg-compact-bar" aria-label="Active scan summary bar">
            <div className="cg-compact-info">
              <span className="cg-compact-label">Scanned template</span>
              <strong className="cg-compact-filename">{scan.filename}</strong>
              <span
                className={`cg-status-badge ${
                  scan.status === 'failed' ? 'cg-status-failed' : 'cg-status-ok'
                }`}
              >
                {scan.status}
              </span>
            </div>
            <div className="cg-compact-actions">
              <label htmlFor="template-upload" className="cg-btn cg-btn-secondary cg-btn-sm">
                Upload new file
              </label>
              <button
                type="button"
                className="cg-btn cg-btn-ghost cg-btn-sm"
                onClick={() => setShowUploadPanel(true)}
                disabled={isScanning}
              >
                Samples
              </button>
            </div>
          </section>
        )}

        {/* Loading indicator */}
        {isScanning && (
          <section className="cg-loading-card" role="status" aria-live="polite">
            <span className="cg-spinner" aria-hidden="true" />
            <div>
              <strong>Scanning {activeFileLabel ?? 'template'}...</strong>
              <p className="cg-muted-text">
                Running CloudFormation parser, Checkov, and cfn-lint. This may take 15–30 seconds.
              </p>
            </div>
          </section>
        )}

        {/* Upload card: centred hero before scan, or expandable when switching templates */}
        {showUploadPanel && (
          <section
            className={`cg-card ${scan ? '' : 'cg-upload-centered'}`}
            aria-label="Template upload"
          >
            <div className="cg-card-head">
              <h2>Upload CloudFormation Template</h2>
              <p className="cg-muted-text">
                Accepts one <code>.yaml</code>, <code>.yml</code>, or <code>.json</code> file up to
                1 MB. Templates are never executed or deployed.
              </p>
            </div>

            <div
              className={`cg-dropzone ${isDragging ? 'cg-dropzone-active' : ''}`}
              tabIndex={0}
              role="region"
              aria-label="Drop CloudFormation file here"
              onDragOver={(e) => {
                e.preventDefault()
                setIsDragging(true)
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={onDrop}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  fileInputRef.current?.click()
                }
              }}
            >
              <label htmlFor="template-upload" className="cg-btn cg-btn-primary">
                {isScanning ? 'Scanning template...' : 'Choose template file'}
              </label>
              <p className="cg-drop-hint">
                or drag and drop a CloudFormation file here (max 1 MB)
              </p>
            </div>

            <div className="cg-samples">
              <div className="cg-samples-label">Or scan a sample template</div>
              <div className="cg-sample-grid">
                {SAMPLE_TEMPLATES.map((sample) => (
                  <div key={sample.name} className="cg-sample-item">
                    <button
                      type="button"
                      className="cg-sample-btn"
                      disabled={isScanning}
                      onClick={() => void handleUseSample(sample.name)}
                    >
                      {sample.label}
                    </button>
                    <a
                      href={`${API_BASE_URL}/api/samples/${encodeURIComponent(sample.name)}`}
                      target="_blank"
                      rel="noreferrer"
                      className="cg-source-link"
                      aria-label={`View source for ${sample.label}`}
                    >
                      View source
                    </a>
                  </div>
                ))}
              </div>
            </div>

            {error && (
              <div className="cg-alert cg-alert-error" role="alert">
                <strong>Upload error:</strong> {error}
              </div>
            )}
          </section>
        )}

        {/* Inline error when upload panel is collapsed */}
        {!showUploadPanel && error && (
          <div className="cg-alert cg-alert-error" role="alert">
            <strong>Scan error:</strong> {error}
          </div>
        )}

        {/* Scan Failed Banner */}
        {scan && scan.status === 'failed' && (
          <section className="cg-card cg-failed-card" role="alert" aria-label="Scan failure">
            <div className="cg-card-head">
              <h2>Scan Failed</h2>
              <p className="cg-failed-msg">
                {scan.error || 'One or more security scanners failed to complete.'}
              </p>
            </div>
            <p className="cg-muted-text">
              File: <code>{scan.filename}</code> &middot; Scan ID: <code>{scan.id}</code>
            </p>
          </section>
        )}

        {/* Non-fatal notices (e.g. Qdrant fallback or LLM unavailable) */}
        {scan && scan.status === 'completed' && scan.notices && scan.notices.length > 0 && (
          <section className="cg-notice-card" role="status" aria-label="Scan notices">
            <strong>Notice:</strong>
            <ul className="cg-notice-list">
              {scan.notices.map((msg, idx) => (
                <li key={idx}>{msg}</li>
              ))}
            </ul>
          </section>
        )}

        {/* FINDINGS FIRST (when scan completed) */}
        {scan && scan.status === 'completed' && (
          <section className="cg-card" aria-label="Scan findings">
            <div className="cg-section-header">
              <div>
                <h2>Findings</h2>
                <p className="cg-muted-text">
                  {securityCount} security &middot; {correctnessCount} correctness &middot;{' '}
                  {scan.finding_count} total
                </p>
              </div>
              <div className="cg-header-actions">
                <button
                  type="button"
                  className="cg-btn cg-btn-primary cg-btn-sm"
                  disabled={selectedFindingIds.length === 0 || isRemediating || isScanning}
                  onClick={() => void handleProposeFix()}
                >
                  {isRemediating
                    ? 'Proposing fix...'
                    : `Propose Fix (${selectedFindingIds.length} selected)`}
                </button>
                <button
                  type="button"
                  className="cg-btn cg-btn-secondary cg-btn-sm"
                  disabled={isExporting}
                  onClick={() => void handleExportReport('markdown')}
                >
                  Export Markdown
                </button>
                <button
                  type="button"
                  className="cg-btn cg-btn-secondary cg-btn-sm"
                  disabled={isExporting}
                  onClick={() => void handleExportReport('json')}
                >
                  Export JSON
                </button>
              </div>
            </div>

            <div className="cg-severity-grid" aria-label="Severity counts">
              {SEVERITIES.map((sev) => {
                const count = scan.severity_counts[sev]
                const active = severityFilter === sev
                return (
                  <button
                    key={sev}
                    type="button"
                    aria-pressed={active}
                    className={`cg-sev-tile cg-sev-${sev.toLowerCase()} ${
                      active ? 'cg-sev-active' : ''
                    }`}
                    onClick={() => setSeverityFilter(active ? 'ALL' : sev)}
                  >
                    <span className="cg-sev-count">{count}</span>
                    <span className="cg-sev-label">{sev}</span>
                  </button>
                )
              })}
            </div>

            <div className="cg-filters">
              <label className="cg-filter-group">
                <span>Severity</span>
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value as Severity | 'ALL')}
                >
                  <option value="ALL">All severities</option>
                  {SEVERITIES.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
              </label>

              <label className="cg-filter-group">
                <span>Type</span>
                <select
                  value={kindFilter}
                  onChange={(e) => setKindFilter(e.target.value as FindingKind | 'ALL')}
                >
                  <option value="ALL">All ({findings.length})</option>
                  <option value="security">Security ({securityCount})</option>
                  <option value="correctness">Correctness ({correctnessCount})</option>
                </select>
              </label>

              <label className="cg-filter-group">
                <span>Source</span>
                <select
                  value={sourceFilter}
                  onChange={(e) => setSourceFilter(e.target.value as FindingSource | 'ALL')}
                >
                  <option value="ALL">All sources</option>
                  <option value="checkov">Checkov</option>
                  <option value="cfn-lint">cfn-lint</option>
                  <option value="llm">AI-suggested (LLM)</option>
                </select>
              </label>

              {(severityFilter !== 'ALL' || kindFilter !== 'ALL' || sourceFilter !== 'ALL') && (
                <button
                  type="button"
                  className="cg-btn cg-btn-ghost cg-btn-sm"
                  onClick={resetFilters}
                >
                  Reset filters
                </button>
              )}
            </div>

            {findings.length === 0 ? (
              <div className="cg-alert cg-alert-ok">
                No security or correctness findings detected for this template.
              </div>
            ) : filteredFindings.length === 0 ? (
              <div className="cg-empty-state">
                No findings match the current filters.
              </div>
            ) : (
              <div className="cg-table-wrap">
                <table className="cg-table">
                  <thead>
                    <tr>
                      <th aria-label="Select finding for remediation">Fix</th>
                      <th>Severity</th>
                      <th>Type</th>
                      <th>Issue</th>
                      <th>Resource</th>
                      <th>Line</th>
                      <th>Rules</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFindings.map((finding) => {
                      const rules =
                        finding.rule_ids.length > 0 ? finding.rule_ids : [finding.rule_id]
                      const isExpanded = Boolean(expandedIds[finding.id])
                      const isSelected = selectedFindingIds.includes(finding.id)
                      return (
                        <Fragment key={finding.id}>
                          <tr className={isExpanded ? 'cg-row-expanded' : ''}>
                            <td>
                              <input
                                type="checkbox"
                                className="cg-checkbox"
                                checked={isSelected}
                                aria-label={`Select ${getDisplayTitle(finding)} for remediation`}
                                onChange={() => toggleFindingSelection(finding.id)}
                              />
                            </td>
                            <td>
                              <span
                                className={`cg-pill cg-pill-${finding.severity.toLowerCase()}`}
                              >
                                {finding.severity}
                              </span>
                            </td>
                            <td>
                              <span
                                className={`cg-kind-pill ${
                                  finding.finding_kind === 'security'
                                    ? 'cg-kind-security'
                                    : 'cg-kind-correctness'
                                }`}
                              >
                                {finding.finding_kind === 'security'
                                  ? 'Security'
                                  : 'Correctness'}
                              </span>
                            </td>
                            <td>
                              <div className="cg-finding-title">{getDisplayTitle(finding)}</div>
                              <div className="cg-finding-sources">
                                <span
                                  className={`cg-verify-pill ${
                                    finding.confirmed ? 'cg-verify-confirmed' : 'cg-verify-ai'
                                  }`}
                                >
                                  {finding.confirmed ? 'Confirmed' : 'AI-suggested'}
                                </span>
                                {finding.confidence === 'needs_review' && (
                                  <span className="cg-verify-pill cg-verify-review">
                                    Needs review
                                  </span>
                                )}
                                {finding.sources.map((src) => (
                                  <span key={src} className="cg-source-tag">
                                    {src}
                                  </span>
                                ))}
                              </div>
                            </td>
                            <td>
                              <code>{finding.resource_id ?? '—'}</code>
                              {finding.resource_type && (
                                <div className="cg-cell-sub">{finding.resource_type}</div>
                              )}
                            </td>
                            <td>{finding.line ?? '—'}</td>
                            <td>
                              <span className="cg-rule-count">
                                {rules.length === 1 ? (
                                  <code>{rules[0]}</code>
                                ) : (
                                  <>
                                    <code>{rules[0]}</code>
                                    <span className="cg-more-rules">+{rules.length - 1}</span>
                                  </>
                                )}
                              </span>
                            </td>
                            <td>
                              <button
                                type="button"
                                className="cg-details-toggle"
                                aria-expanded={isExpanded}
                                onClick={() => toggleDetails(finding.id)}
                              >
                                {isExpanded ? 'Hide details' : 'Show details'}
                              </button>
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="cg-details-row">
                              <td colSpan={8}>
                                <div className="cg-detail-stack">
                                  <div className="cg-detail-explanation">
                                    <div className="cg-detail-heading">Explanation</div>
                                    {finding.explanation ? (
                                      <p className="cg-explanation-text">{finding.explanation}</p>
                                    ) : (
                                      <p className="cg-muted-text">
                                        No AI explanation available for this finding.
                                      </p>
                                    )}
                                  </div>

                                  {finding.references && finding.references.length > 0 && (
                                    <div className="cg-detail-sources">
                                      <div className="cg-detail-heading">AWS Documentation Sources</div>
                                      <ul className="cg-ref-list">
                                        {finding.references.map((ref) => (
                                          <li key={ref.source_id}>
                                            <a
                                              href={ref.url}
                                              target="_blank"
                                              rel="noreferrer"
                                              className="cg-ref-link"
                                            >
                                              {ref.title}
                                            </a>
                                            <span className="cg-ref-id">({ref.source_id})</span>
                                          </li>
                                        ))}
                                      </ul>
                                    </div>
                                  )}

                                  <dl className="cg-details-grid">
                                    <div>
                                      <dt>Scanner message</dt>
                                      <dd>{finding.title}</dd>
                                    </div>
                                    <div>
                                      <dt>Category</dt>
                                      <dd>
                                        <code>{finding.category}</code>
                                      </dd>
                                    </div>
                                    <div>
                                      <dt>All rule IDs ({rules.length})</dt>
                                      <dd className="cg-rule-list">
                                        {rules.map((r) => (
                                          <code key={r}>{r}</code>
                                        ))}
                                      </dd>
                                    </div>
                                    {finding.evidence && (
                                      <div>
                                        <dt>Evaluated properties / path</dt>
                                        <dd className="cg-evidence-text">
                                          <code>{finding.evidence}</code>
                                        </dd>
                                      </div>
                                    )}
                                  </dl>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {/* REMEDIATION DIFF, VALIDATION & APPROVAL PANEL */}
        {scan && scan.status === 'completed' && (remediationError || proposal || isRemediating) && (
          <section className="cg-card" aria-label="Remediation proposal and validation">
            <div className="cg-section-header">
              <div>
                <h2>Proposed Remediation</h2>
                <p className="cg-muted-text">
                  Review the masked diff and run validation before downloading the patched template.
                  Your original uploaded file is never overwritten.
                </p>
              </div>
              {proposal && (
                <button
                  type="button"
                  className="cg-btn cg-btn-primary cg-btn-sm"
                  disabled={isValidating}
                  onClick={() => void handleValidateFix()}
                >
                  {isValidating ? 'Re-scanning fix...' : 'Validate Fix'}
                </button>
              )}
            </div>

            {isRemediating && (
              <div className="cg-loading-card" style={{ marginTop: '1rem' }} role="status">
                <span className="cg-spinner" aria-hidden="true" />
                <div>
                  <strong>Generating minimal remediation patch...</strong>
                  <p className="cg-muted-text">
                    Secrets are masked before sending to the LLM.
                  </p>
                </div>
              </div>
            )}

            {remediationError && (
              <div className="cg-alert cg-alert-error" role="alert">
                <strong>Remediation error:</strong> {remediationError}
              </div>
            )}

            {proposal && (
              <div className="cg-remediation-body">
                <div className="cg-remediation-summary">
                  <div className="cg-detail-heading">Summary &amp; Deployment Risks</div>
                  <p className="cg-explanation-text">{proposal.summary}</p>
                </div>

                <div>
                  <div className="cg-detail-heading">Unified Diff (Secrets Masked)</div>
                  <pre className="cg-diff-box" aria-label="Unified diff">
                    {(proposal.diff || 'No diff changes.').split('\n').map((line, idx) => {
                      let cls = 'cg-diff-line'
                      if (line.startsWith('+++') || line.startsWith('---')) {
                        cls += ' cg-diff-meta'
                      } else if (line.startsWith('@@')) {
                        cls += ' cg-diff-hunk'
                      } else if (line.startsWith('+')) {
                        cls += ' cg-diff-add'
                      } else if (line.startsWith('-')) {
                        cls += ' cg-diff-del'
                      }
                      return (
                        <div key={idx} className={cls}>
                          {line || ' '}
                        </div>
                      )
                    })}
                  </pre>
                </div>

                {validation && (
                  <div className="cg-validation-box" aria-label="Validation results">
                    <div className="cg-detail-heading">Validation Results</div>
                    <div className="cg-val-checks">
                      <span
                        className={`cg-status-badge ${
                          validation.valid_syntax ? 'cg-status-ok' : 'cg-status-failed'
                        }`}
                      >
                        Syntax &amp; cfn-lint: {validation.valid_syntax ? 'Pass' : 'Fail'}
                      </span>
                      <span
                        className={`cg-status-badge ${
                          validation.resources_preserved ? 'cg-status-ok' : 'cg-status-failed'
                        }`}
                      >
                        Resources Preserved: {validation.resources_preserved ? 'Yes' : 'No'}
                      </span>
                      <span
                        className={`cg-status-badge ${
                          validation.new_findings_count === 0 ? 'cg-status-ok' : 'cg-status-failed'
                        }`}
                      >
                        New Security Findings: {validation.new_findings_count}
                      </span>
                    </div>

                    <ul className="cg-val-list">
                      {validation.results.map((res) => {
                        const orig = findings.find((f) => f.id === res.finding_id)
                        const badgeClass =
                          res.status === 'resolved'
                            ? 'cg-val-resolved'
                            : res.status === 'needs_manual_review'
                              ? 'cg-val-review'
                              : 'cg-val-unresolved'
                        const badgeLabel =
                          res.status === 'resolved'
                            ? 'Resolved'
                            : res.status === 'needs_manual_review'
                              ? 'Needs manual review'
                              : 'Unresolved'
                        return (
                          <li key={res.finding_id} className="cg-val-item">
                            <span className={`cg-verify-pill ${badgeClass}`}>{badgeLabel}</span>
                            <strong>{orig ? getDisplayTitle(orig) : res.finding_id}</strong>
                            <span className="cg-muted-text"> — {res.reason}</span>
                          </li>
                        )
                      })}
                    </ul>

                    {beforeAfterSeverity && (
                      <div className="cg-before-after" aria-label="Before and after severity summary">
                        <div className="cg-detail-heading">Before vs. After Severity Summary</div>
                        <div className="cg-table-wrap">
                          <table className="cg-table cg-compact-table">
                            <thead>
                              <tr>
                                <th>Stage</th>
                                {SEVERITIES.map((sev) => (
                                  <th key={sev}>{sev}</th>
                                ))}
                                <th>Total</th>
                              </tr>
                            </thead>
                            <tbody>
                              <tr>
                                <td>
                                  <strong>Before</strong>
                                </td>
                                {SEVERITIES.map((sev) => (
                                  <td key={sev}>{beforeAfterSeverity.before[sev]}</td>
                                ))}
                                <td>
                                  <strong>{beforeAfterSeverity.beforeTotal}</strong>
                                </td>
                              </tr>
                              <tr>
                                <td>
                                  <strong>After</strong>
                                </td>
                                {SEVERITIES.map((sev) => (
                                  <td key={sev}>{beforeAfterSeverity.after[sev]}</td>
                                ))}
                                <td>
                                  <strong>{beforeAfterSeverity.afterTotal}</strong>
                                </td>
                              </tr>
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                <div className="cg-download-bar">
                  {!validation ? (
                    <p className="cg-muted-text">
                      Run <strong>Validate Fix</strong> before downloading the patched template.
                    </p>
                  ) : (
                    <>
                      <label className="cg-approval-label">
                        <input
                          type="checkbox"
                          className="cg-checkbox"
                          checked={approvedDownload}
                          onChange={(e) => setApprovedDownload(e.target.checked)}
                        />
                        <span>
                          I have reviewed the diff and understand that a passing re-scan does not
                          guarantee identical runtime behavior.
                        </span>
                      </label>
                      {validation.results.some((r) => r.status !== 'resolved') && (
                        <p className="cg-approval-warning" role="alert">
                          Warning: One or more selected findings are still unresolved or need manual
                          review.
                        </p>
                      )}
                      <button
                        type="button"
                        className="cg-btn cg-btn-primary"
                        disabled={!approvedDownload}
                        onClick={handleDownloadPatchedTemplate}
                      >
                        Download Patched Template
                      </button>
                    </>
                  )}
                </div>
              </div>
            )}
          </section>
        )}

        {/* RESOURCE SUMMARY BELOW FINDINGS */}
        {scan && (
          <section className="cg-card" aria-label="Parsed resource summary">
            <div className="cg-card-head">
              <h2>Resource Summary</h2>
            </div>

            <div className="cg-summary-cards">
              <div className="cg-summary-tile">
                <span className="cg-summary-label">Resources</span>
                <strong className="cg-summary-value">{scan.resource_count}</strong>
              </div>
              <div className="cg-summary-tile">
                <span className="cg-summary-label">Template</span>
                <strong className="cg-summary-value cg-truncate" title={scan.filename}>
                  {scan.filename}
                </strong>
              </div>
              <div className="cg-summary-tile">
                <span className="cg-summary-label">IaC Type</span>
                <strong className="cg-summary-value">{scan.iac_type}</strong>
              </div>
              <div className="cg-summary-tile">
                <span className="cg-summary-label">Scan ID</span>
                <code className="cg-summary-id">{scan.id}</code>
              </div>
            </div>

            <div className="cg-table-wrap">
              <table className="cg-table">
                <thead>
                  <tr>
                    <th>Logical ID</th>
                    <th>Resource Type</th>
                    <th>Line</th>
                    <th>References</th>
                  </tr>
                </thead>
                <tbody>
                  {scan.resources.map((resource) => (
                    <tr key={resource.logical_id}>
                      <td>
                        <code>{resource.logical_id}</code>
                      </td>
                      <td>
                        <code>{resource.resource_type}</code>
                      </td>
                      <td>{resource.line ?? '—'}</td>
                      <td>
                        {resource.references.length > 0 ? (
                          <div className="cg-rule-list">
                            {resource.references.map((ref) => (
                              <code key={ref}>{ref}</code>
                            ))}
                          </div>
                        ) : (
                          <span className="cg-muted-text">None</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>
    </div>
  )
}

export default App
