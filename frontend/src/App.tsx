import { useRef, useState } from 'react'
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
import { FindingsSection } from './components/FindingsSection'
import { Header } from './components/Header'
import { AlertTriangleIcon, CheckCircleIcon, UploadCloudIcon } from './components/Icons'
import { RemediationWorkspace } from './components/RemediationWorkspace'
import { ResourceInventory } from './components/ResourceInventory'
import { UploadHero } from './components/UploadHero'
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
import { MAX_FILE_BYTES } from './utils/findings'
import './App.css'

interface ToastMessage {
  kind: 'success' | 'error'
  text: string
}

function App() {
  const [scan, setScan] = useState<ScanSummary | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({})
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<ToastMessage | null>(null)
  const [isScanning, setIsScanning] = useState(false)
  const [activeFileLabel, setActiveFileLabel] = useState<string | null>(null)
  const [isDragging, setIsDragging] = useState(false)
  const [showUploadPanel, setShowUploadPanel] = useState(true)

  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL')
  const [kindFilter, setKindFilter] = useState<FindingKind | 'ALL'>('ALL')
  const [sourceFilter, setSourceFilter] = useState<FindingSource | 'ALL'>('ALL')

  // Remediation, validation, approval, and export state
  const [selectedFindingIds, setSelectedFindingIds] = useState<string[]>([])
  const [proposal, setProposal] = useState<RemediationProposal | null>(null)
  const [validation, setValidation] = useState<ValidateRemediationResponse | null>(null)
  const [approvedDownload, setApprovedDownload] = useState(false)
  const [isRemediating, setIsRemediating] = useState(false)
  const [isValidating, setIsValidating] = useState(false)
  const [isExporting, setIsExporting] = useState(false)
  const [remediationError, setRemediationError] = useState<string | null>(null)

  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const toastTimerRef = useRef<number | null>(null)

  function showToast(kind: 'success' | 'error', text: string) {
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current)
    }
    setToast({ kind, text })
    toastTimerRef.current = window.setTimeout(() => setToast(null), 3600)
  }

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
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  function jumpToSection(sectionId: string) {
    const el = document.getElementById(sectionId)
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }

  function toggleDetails(findingId: string) {
    setExpandedIds((prev) => ({ ...prev, [findingId]: !prev[findingId] }))
  }

  function toggleFindingSelection(findingId: string) {
    setSelectedFindingIds((prev) =>
      prev.includes(findingId) ? prev.filter((id) => id !== findingId) : [...prev, findingId],
    )
  }

  function toggleSelectAllVisible(visibleIds: string[]) {
    const allSelected =
      visibleIds.length > 0 && visibleIds.every((id) => selectedFindingIds.includes(id))
    if (allSelected) {
      setSelectedFindingIds((prev) => prev.filter((id) => !visibleIds.includes(id)))
    } else {
      setSelectedFindingIds((prev) => Array.from(new Set([...prev, ...visibleIds])))
    }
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
        showToast(
          'success',
          `Scan completed: ${result.finding_count} finding${result.finding_count === 1 ? '' : 's'} across ${result.resource_count} resource${result.resource_count === 1 ? '' : 's'}.`,
        )
      } else {
        setFindings([])
        showToast('error', 'Scan finished with scanner failure.')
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
        showToast('success', `Scanned ${sampleName}: ${result.finding_count} findings found.`)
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

  async function handleProposeFix() {
    if (!scan || selectedFindingIds.length === 0) return
    setRemediationError(null)
    setValidation(null)
    setApprovedDownload(false)
    setIsRemediating(true)
    try {
      const result = await proposeRemediation(scan.id, selectedFindingIds)
      setProposal(result)
      showToast('success', 'Proposed remediation generated. Review the masked diff and validate.')
      window.setTimeout(() => jumpToSection('section-remediation'), 80)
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
      const resolvedCount = result.results.filter((r) => r.status === 'resolved').length
      showToast(
        'success',
        `Validation complete: ${resolvedCount}/${result.results.length} finding(s) resolved.`,
      )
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
    showToast('success', `Downloaded ${patchedName}`)
  }

  async function handleExportReport(format: ReportFormat) {
    if (!scan) return
    setRemediationError(null)
    setIsExporting(true)
    try {
      const report = await fetchReport(scan.id, format)
      const text =
        typeof report.content === 'string'
          ? report.content
          : JSON.stringify(report.content, null, 2)
      const ext = format === 'json' ? 'json' : 'md'
      const mime = format === 'json' ? 'application/json' : 'text/markdown'
      const file = `cloudguard-report-${scan.id.slice(0, 8)}.${ext}`
      triggerDownload(file, text, mime)
      showToast('success', `Exported ${file}`)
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

  function handleCopyText(text: string, label: string) {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(text)
      showToast('success', `${label} copied to clipboard.`)
    }
  }

  return (
    <div className="cg-shell">
      <Header
        scan={scan}
        showUploadPanel={showUploadPanel}
        isScanning={isScanning}
        hasProposal={Boolean(proposal)}
        selectedCount={selectedFindingIds.length}
        onToggleUploadPanel={() => setShowUploadPanel((prev) => !prev)}
        onScanAnother={handleScanAnother}
        onJumpToSection={jumpToSection}
      />

      {toast && (
        <div
          className={`cg-toast ${toast.kind === 'error' ? 'cg-toast-error' : 'cg-toast-ok'}`}
          role="status"
          aria-live="polite"
        >
          {toast.kind === 'error' ? (
            <AlertTriangleIcon size={15} />
          ) : (
            <CheckCircleIcon size={15} />
          )}
          <span>{toast.text}</span>
        </div>
      )}

      <main className="cg-main">
        {/* Shared hidden file input */}
        <input
          ref={fileInputRef}
          id="template-upload"
          type="file"
          accept=".yaml,.yml,.json"
          onChange={onFileInputChange}
          disabled={isScanning}
          className="cg-sr-only"
        />

        {/* Compact bar shown above findings once a scan completes */}
        {scan && !showUploadPanel && (
          <section className="cg-compact-bar" aria-label="Active scan summary">
            <div className="cg-compact-info">
              <span className="cg-compact-label">Active Scan</span>
              <strong className="cg-compact-filename">{scan.filename}</strong>
              <span
                className={`cg-status-badge ${
                  scan.status === 'failed' ? 'cg-status-failed' : 'cg-status-ok'
                }`}
              >
                {scan.status}
              </span>
              <span className="cg-compact-meta">
                {scan.resource_count} {scan.resource_count === 1 ? 'resource' : 'resources'}
              </span>
            </div>
            <div className="cg-compact-actions">
              <label htmlFor="template-upload" className="cg-btn cg-btn-secondary cg-btn-xs">
                <UploadCloudIcon size={14} />
                Upload new file
              </label>
              <button
                type="button"
                className="cg-btn cg-btn-ghost cg-btn-xs"
                onClick={() => setShowUploadPanel(true)}
                disabled={isScanning}
              >
                Samples
              </button>
            </div>
          </section>
        )}

        {/* Loading skeleton while scanning */}
        {isScanning && (
          <section className="cg-loading-shell" role="status" aria-live="polite">
            <div className="cg-loading-card">
              <span className="cg-spinner" aria-hidden="true" />
              <div>
                <strong>Scanning {activeFileLabel ?? 'template'}...</strong>
                <p className="cg-muted-text">
                  Parsing CloudFormation resources, running Checkov &amp; cfn-lint in parallel,
                  retrieving AWS guidance, and analyzing findings.
                </p>
              </div>
            </div>
            <div className="cg-skeleton-grid" aria-hidden="true">
              <div className="cg-skeleton-box" />
              <div className="cg-skeleton-box" />
              <div className="cg-skeleton-box" />
              <div className="cg-skeleton-box" />
            </div>
          </section>
        )}

        {/* Landing / Upload experience */}
        {showUploadPanel && (
          <UploadHero
            compactMode={Boolean(scan)}
            isDragging={isDragging}
            isScanning={isScanning}
            error={error}
            fileInputRef={fileInputRef}
            onDragOver={(e) => {
              e.preventDefault()
              setIsDragging(true)
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={onDrop}
            onUseSample={(name) => void handleUseSample(name)}
          />
        )}

        {!showUploadPanel && error && (
          <div className="cg-alert cg-alert-error cg-alert-flex" role="alert">
            <AlertTriangleIcon size={16} />
            <span>
              <strong>Scan error:</strong> {error}
            </span>
          </div>
        )}

        {/* Scan Failed Banner */}
        {scan && scan.status === 'failed' && (
          <section className="cg-card cg-failed-card" role="alert" aria-label="Scan failure">
            <div className="cg-title-with-icon">
              <AlertTriangleIcon size={18} />
              <h2>Scan Failed</h2>
            </div>
            <p className="cg-failed-msg">
              {scan.error || 'One or more security scanners failed to complete.'}
            </p>
            <p className="cg-muted-text">
              File: <code>{scan.filename}</code> &middot; Scan ID: <code>{scan.id}</code>
            </p>
          </section>
        )}

        {/* Non-fatal notices (Qdrant fallback / LLM unavailable) */}
        {scan && scan.status === 'completed' && scan.notices && scan.notices.length > 0 && (
          <section className="cg-notice-card" role="status" aria-label="Scan notices">
            <div className="cg-notice-head">
              <AlertTriangleIcon size={15} />
              <strong>Notice</strong>
            </div>
            <ul className="cg-notice-list">
              {scan.notices.map((msg, idx) => (
                <li key={idx}>{msg}</li>
              ))}
            </ul>
          </section>
        )}

        {/* FINDINGS FIRST */}
        {scan && scan.status === 'completed' && (
          <FindingsSection
            scan={scan}
            findings={findings}
            selectedFindingIds={selectedFindingIds}
            expandedIds={expandedIds}
            severityFilter={severityFilter}
            kindFilter={kindFilter}
            sourceFilter={sourceFilter}
            isRemediating={isRemediating}
            isScanning={isScanning}
            isExporting={isExporting}
            onSeverityFilterChange={setSeverityFilter}
            onKindFilterChange={setKindFilter}
            onSourceFilterChange={setSourceFilter}
            onResetFilters={resetFilters}
            onToggleSelection={toggleFindingSelection}
            onToggleSelectAllVisible={toggleSelectAllVisible}
            onToggleDetails={toggleDetails}
            onProposeFix={() => void handleProposeFix()}
            onExportReport={(fmt) => void handleExportReport(fmt)}
          />
        )}

        {/* AI REMEDIATION WORKSPACE */}
        {scan &&
          scan.status === 'completed' &&
          (remediationError || proposal || isRemediating) && (
            <RemediationWorkspace
              scan={scan}
              findings={findings}
              proposal={proposal}
              validation={validation}
              approvedDownload={approvedDownload}
              isRemediating={isRemediating}
              isValidating={isValidating}
              remediationError={remediationError}
              onValidateFix={() => void handleValidateFix()}
              onApprovalChange={setApprovedDownload}
              onDownloadPatched={handleDownloadPatchedTemplate}
              onCopyTemplate={(txt) => handleCopyText(txt, 'Remediation content')}
            />
          )}

        {/* RESOURCE INVENTORY */}
        {scan && (
          <ResourceInventory
            scan={scan}
            onCopyScanId={(id) => handleCopyText(id, 'Scan ID')}
          />
        )}
      </main>
    </div>
  )
}

export default App
