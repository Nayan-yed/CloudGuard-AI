import { useMemo, useRef, useState } from 'react'
import type { ChangeEvent, DragEvent } from 'react'
import {
  API_BASE_URL,
  ApiError,
  fetchSampleFile,
  getFindings,
  uploadTemplate,
} from './api/client'
import type {
  Finding,
  FindingKind,
  FindingSource,
  ScanSummary,
  Severity,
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

function App() {
  const [scan, setScan] = useState<ScanSummary | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [error, setError] = useState<string | null>(null)
  const [isScanning, setIsScanning] = useState(false)
  const [isDragging, setIsDragging] = useState(false)
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL')
  const [kindFilter, setKindFilter] = useState<FindingKind | 'ALL'>('ALL')
  const [sourceFilter, setSourceFilter] = useState<FindingSource | 'ALL'>('ALL')
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  function resetFilters() {
    setSeverityFilter('ALL')
    setKindFilter('ALL')
    setSourceFilter('ALL')
  }

  async function runUploadAndFetch(file: File) {
    setError(null)
    resetFilters()

    if (file.size > MAX_FILE_BYTES) {
      setError('Uploaded file exceeds the 1 MB maximum size limit.')
      return
    }

    setIsScanning(true)
    try {
      const result = await uploadTemplate(file)
      setScan(result)
      if (result.status === 'completed') {
        const findingsResp = await getFindings(result.id)
        setFindings(findingsResp.findings)
      } else {
        setFindings([])
      }
    } catch (err) {
      setScan(null)
      setFindings([])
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
    resetFilters()
    setIsScanning(true)
    try {
      const sampleFile = await fetchSampleFile(sampleName)
      const result = await uploadTemplate(sampleFile)
      setScan(result)
      if (result.status === 'completed') {
        const findingsResp = await getFindings(result.id)
        setFindings(findingsResp.findings)
      } else {
        setFindings([])
      }
    } catch (err) {
      setScan(null)
      setFindings([])
      if (err instanceof ApiError) {
        setError(err.message)
      } else if (err instanceof Error) {
        setError(`Could not scan sample template (${err.message}).`)
      } else {
        setError('Could not scan sample template.')
      }
    } finally {
      setIsScanning(false)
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

  return (
    <div className="cg-page">
      <header className="cg-header">
        <div>
          <h1>CloudGuard AI</h1>
          <p className="cg-subtitle">
            Upload an AWS CloudFormation template (<code>.yaml</code>, <code>.yml</code>, or{' '}
            <code>.json</code>, up to 1 MB) to run Checkov and cfn-lint security analysis.
          </p>
        </div>
      </header>

      <main className="cg-main">
        <section className="cg-card" aria-label="Template upload">
          <h2>Upload CloudFormation Template</h2>
          <div
            className={`cg-dropzone ${isDragging ? 'cg-dropzone-active' : ''}`}
            onDragOver={(e) => {
              e.preventDefault()
              setIsDragging(true)
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={onDrop}
          >
            <input
              ref={fileInputRef}
              id="template-upload"
              type="file"
              accept=".yaml,.yml,.json"
              onChange={onFileInputChange}
              disabled={isScanning}
              className="cg-file-input"
            />
            <label htmlFor="template-upload" className="cg-upload-button">
              {isScanning ? 'Scanning with Checkov & cfn-lint...' : 'Choose template file'}
            </label>
            <p className="cg-drop-hint">
              or drag and drop a CloudFormation YAML/JSON file here (max 1 MB)
            </p>
          </div>

          <div className="cg-samples">
            <span className="cg-samples-label">Try a sample template:</span>
            <div className="cg-sample-list">
              {SAMPLE_TEMPLATES.map((sample) => (
                <button
                  key={sample.name}
                  type="button"
                  className="cg-sample-chip"
                  disabled={isScanning}
                  onClick={() => void handleUseSample(sample.name)}
                >
                  {sample.label}
                </button>
              ))}
            </div>
          </div>

          {error && (
            <div className="cg-error" role="alert">
              <strong>Upload error:</strong> {error}
            </div>
          )}
        </section>

        {scan && scan.status === 'failed' && (
          <section className="cg-card cg-failed-card" role="alert" aria-label="Scan failure">
            <h2>Scan Failed</h2>
            <p className="cg-failed-msg">
              {scan.error || 'One or more security scanners failed to complete.'}
            </p>
            <p className="cg-meta">
              <strong>File:</strong> {scan.filename} &middot; <strong>Scan ID:</strong>{' '}
              <code>{scan.id}</code>
            </p>
          </section>
        )}

        {scan && scan.status === 'completed' && (
          <section className="cg-card" aria-label="Scan findings">
            <div className="cg-summary-header">
              <div>
                <h2>Scan Results</h2>
                <p className="cg-meta">
                  <strong>File:</strong> {scan.filename} &middot;{' '}
                  <strong>Status:</strong> <span className="cg-badge">{scan.status}</span> &middot;{' '}
                  <strong>Security:</strong> {securityCount} &middot;{' '}
                  <strong>Correctness:</strong> {correctnessCount}
                </p>
              </div>
              <div className="cg-stat">
                <span className="cg-stat-value">{scan.finding_count}</span>
                <span className="cg-stat-label">
                  {scan.finding_count === 1 ? 'Finding' : 'Findings'}
                </span>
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
                    className={`cg-sev-tile cg-sev-${sev.toLowerCase()} ${active ? 'cg-sev-active' : ''}`}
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
                <span>Scanner</span>
                <select
                  value={sourceFilter}
                  onChange={(e) => setSourceFilter(e.target.value as FindingSource | 'ALL')}
                >
                  <option value="ALL">All scanners</option>
                  <option value="checkov">Checkov</option>
                  <option value="cfn-lint">cfn-lint</option>
                </select>
              </label>

              {(severityFilter !== 'ALL' || kindFilter !== 'ALL' || sourceFilter !== 'ALL') && (
                <button type="button" className="cg-reset-btn" onClick={resetFilters}>
                  Reset filters
                </button>
              )}
            </div>

            {findings.length === 0 ? (
              <div className="cg-clean-banner">
                No security or correctness findings detected for this template.
              </div>
            ) : filteredFindings.length === 0 ? (
              <div className="cg-empty-filter">
                No findings match the current filters.
              </div>
            ) : (
              <div className="cg-table-wrap">
                <table className="cg-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Type</th>
                      <th>Finding</th>
                      <th>Resource</th>
                      <th>Line</th>
                      <th>Rule IDs</th>
                      <th>Sources</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFindings.map((finding) => (
                      <tr key={finding.id}>
                        <td>
                          <span className={`cg-pill cg-pill-${finding.severity.toLowerCase()}`}>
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
                            {finding.finding_kind === 'security' ? 'Security' : 'Correctness'}
                          </span>
                        </td>
                        <td>
                          <div className="cg-finding-title">{finding.title}</div>
                          <div className="cg-finding-sub">
                            <code>{finding.category}</code>
                            {finding.evidence ? ` · ${finding.evidence}` : ''}
                          </div>
                        </td>
                        <td>
                          <div>
                            <code>{finding.resource_id ?? '—'}</code>
                          </div>
                          {finding.resource_type && (
                            <div className="cg-muted cg-small">{finding.resource_type}</div>
                          )}
                        </td>
                        <td>{finding.line ?? '—'}</td>
                        <td>
                          <div className="cg-rule-list">
                            {(finding.rule_ids.length > 0 ? finding.rule_ids : [finding.rule_id]).map(
                              (rule) => (
                                <code key={rule} className="cg-rule-pill">
                                  {rule}
                                </code>
                              ),
                            )}
                          </div>
                        </td>
                        <td>
                          {finding.sources.map((src) => (
                            <span key={src} className="cg-source-pill">
                              {src}
                            </span>
                          ))}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {scan && (
          <section className="cg-card" aria-label="Parsed resource summary">
            <div className="cg-summary-header">
              <div>
                <h2>Resource Summary</h2>
                <p className="cg-meta">
                  <strong>File:</strong> {scan.filename} &middot;{' '}
                  <strong>IaC Type:</strong> {scan.iac_type} &middot;{' '}
                  <strong>Scan ID:</strong> <code>{scan.id}</code>
                </p>
              </div>
              <div className="cg-stat">
                <span className="cg-stat-value">{scan.resource_count}</span>
                <span className="cg-stat-label">
                  {scan.resource_count === 1 ? 'Resource' : 'Resources'}
                </span>
              </div>
            </div>

            <div className="cg-table-wrap" style={{ marginTop: '1rem' }}>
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
                          resource.references.map((ref) => (
                            <code key={ref} className="cg-ref-pill">
                              {ref}
                            </code>
                          ))
                        ) : (
                          <span className="cg-muted">None</span>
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
