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
import { FindingDetailDrawer } from './components/FindingDetailDrawer'
import { FindingsSection } from './components/FindingsSection'
import { Header } from './components/Header'
import { AlertTriangleIcon, CheckCircleIcon } from './components/Icons'
import { OverviewDashboard } from './components/OverviewDashboard'
import { PipelineVisualizer } from './components/PipelineVisualizer'
import { RemediationWorkspace } from './components/RemediationWorkspace'
import { ReportsSection } from './components/ReportsSection'
import { ResourceInventory } from './components/ResourceInventory'
import { Sidebar } from './components/Sidebar'
import type { ActiveView } from './components/Sidebar'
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
  const [activeView, setActiveView] = useState<ActiveView>('new-scan')
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)

  const [scan, setScan] = useState<ScanSummary | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [inspectedFinding, setInspectedFinding] = useState<Finding | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<ToastMessage | null>(null)
  const [isScanning, setIsScanning] = useState(false)
  const [activeFileLabel, setActiveFileLabel] = useState<string | null>(null)
  const [isDragging, setIsDragging] = useState(false)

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
    setInspectedFinding(null)
    setError(null)
    clearRemediationState()
    resetFilters()
    setActiveView('new-scan')
    window.scrollTo({ top: 0, behavior: 'smooth' })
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
    setInspectedFinding(null)
    clearRemediationState()
    resetFilters()

    if (file.size > MAX_FILE_BYTES) {
      setError('Uploaded file exceeds the 1 MB maximum size limit.')
      setActiveView('new-scan')
      return
    }

    setIsScanning(true)
    setActiveFileLabel(file.name)
    try {
      const result = await uploadTemplate(file)
      setScan(result)
      if (result.status === 'completed') {
        const findingsResp = await getFindings(result.id)
        setFindings(findingsResp.findings)
        setActiveView('findings')
        showToast(
          'success',
          `Scan completed: ${result.finding_count} finding${result.finding_count === 1 ? '' : 's'} across ${result.resource_count} resource${result.resource_count === 1 ? '' : 's'}.`,
        )
      } else {
        setFindings([])
        setActiveView('overview')
        showToast('error', 'Scan finished with scanner failure.')
      }
    } catch (err) {
      setScan(null)
      setFindings([])
      setActiveView('new-scan')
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
    setInspectedFinding(null)
    clearRemediationState()
    resetFilters()
    setIsScanning(true)
    setActiveFileLabel(sampleName)
    try {
      const sampleFile = await fetchSampleFile(sampleName)
      const result = await uploadTemplate(sampleFile)
      setScan(result)
      if (result.status === 'completed') {
        const findingsResp = await getFindings(result.id)
        setFindings(findingsResp.findings)
        setActiveView('findings')
        showToast('success', `Scanned ${sampleName}: ${result.finding_count} findings found.`)
      } else {
        setFindings([])
        setActiveView('overview')
      }
    } catch (err) {
      setScan(null)
      setFindings([])
      setActiveView('new-scan')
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

  async function runProposeFix(targetIds: string[]) {
    if (!scan || targetIds.length === 0) return
    setRemediationError(null)
    setValidation(null)
    setApprovedDownload(false)
    setIsRemediating(true)
    setInspectedFinding(null)
    setActiveView('remediation')
    try {
      const result = await proposeRemediation(scan.id, targetIds)
      setProposal(result)
      showToast('success', 'Proposed remediation generated. Review the masked diff and validate.')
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

  function handleProposeFix() {
    void runProposeFix(selectedFindingIds)
  }

  function handleProposeSingleFix(findingId: string) {
    const nextIds = selectedFindingIds.includes(findingId)
      ? selectedFindingIds
      : [...selectedFindingIds, findingId]
    setSelectedFindingIds(nextIds)
    void runProposeFix(nextIds)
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

  function handleFilterBySeverityFromOverview(sev: Severity) {
    setSeverityFilter(sev)
    setActiveView('findings')
  }

  return (
    <div className={`cg-app-layout ${sidebarCollapsed ? 'cg-app-collapsed' : ''}`}>
      <Sidebar
        activeView={activeView}
        collapsed={sidebarCollapsed}
        mobileOpen={mobileMenuOpen}
        scan={scan}
        selectedCount={selectedFindingIds.length}
        hasProposal={Boolean(proposal)}
        onSelectView={setActiveView}
        onToggleCollapse={() => setSidebarCollapsed((prev) => !prev)}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="cg-workspace">
        <Header
          activeView={activeView}
          scan={scan}
          isScanning={isScanning}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onScanAnother={handleScanAnother}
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

          {/* Live Scanning State + Real Pipeline Visual */}
          {isScanning && (
            <section className="cg-loading-shell" role="status" aria-live="polite">
              <div className="cg-loading-card">
                <span className="cg-spinner" aria-hidden="true" />
                <div>
                  <strong>Scanning {activeFileLabel ?? 'template'}...</strong>
                  <p className="cg-muted-text">
                    Running Checkov &amp; cfn-lint, retrieving AWS guidance, and analyzing findings.
                  </p>
                </div>
              </div>
              <div className="cg-card">
                <PipelineVisualizer
                  scan={null}
                  isScanning={true}
                  isRemediating={false}
                  isValidating={false}
                  proposal={null}
                  validation={null}
                />
              </div>
            </section>
          )}

          {/* Scan Failed Banner */}
          {scan && scan.status === 'failed' && activeView !== 'new-scan' && (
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
          {scan &&
            scan.status === 'completed' &&
            activeView !== 'new-scan' &&
            scan.notices &&
            scan.notices.length > 0 && (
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

          {/* VIEW: NEW SCAN (Landing / Upload) */}
          {activeView === 'new-scan' && (
            <UploadHero
              compactMode={false}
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

          {/* VIEW: SECURITY OVERVIEW */}
          {activeView === 'overview' && scan && (
            <OverviewDashboard
              scan={scan}
              findings={findings}
              selectedFindingIds={selectedFindingIds}
              isScanning={isScanning}
              isRemediating={isRemediating}
              isValidating={isValidating}
              proposal={proposal}
              validation={validation}
              onNavigate={setActiveView}
              onFilterBySeverity={handleFilterBySeverityFromOverview}
              onInspectFinding={setInspectedFinding}
              onToggleSelection={toggleFindingSelection}
              onCopyScanId={(id) => handleCopyText(id, 'Scan ID')}
            />
          )}

          {/* VIEW: FINDINGS */}
          {activeView === 'findings' && scan && scan.status === 'completed' && (
            <FindingsSection
              scan={scan}
              findings={findings}
              selectedFindingIds={selectedFindingIds}
              inspectedFindingId={inspectedFinding?.id ?? null}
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
              onInspectFinding={setInspectedFinding}
              onProposeFix={handleProposeFix}
              onExportReport={(fmt) => void handleExportReport(fmt)}
            />
          )}

          {/* VIEW: AI REMEDIATION */}
          {activeView === 'remediation' && scan && scan.status === 'completed' && (
            <RemediationWorkspace
              scan={scan}
              findings={findings}
              selectedFindingIds={selectedFindingIds}
              proposal={proposal}
              validation={validation}
              approvedDownload={approvedDownload}
              isRemediating={isRemediating}
              isValidating={isValidating}
              remediationError={remediationError}
              onToggleSelection={toggleFindingSelection}
              onProposeFix={handleProposeFix}
              onValidateFix={() => void handleValidateFix()}
              onApprovalChange={setApprovedDownload}
              onDownloadPatched={handleDownloadPatchedTemplate}
              onCopyTemplate={(txt) => handleCopyText(txt, 'Remediation content')}
            />
          )}

          {/* VIEW: RESOURCE INVENTORY */}
          {activeView === 'resources' && scan && (
            <ResourceInventory
              scan={scan}
              onCopyScanId={(id) => handleCopyText(id, 'Scan ID')}
            />
          )}

          {/* VIEW: REPORTS & EXPORTS */}
          {activeView === 'reports' && scan && scan.status === 'completed' && (
            <ReportsSection
              scan={scan}
              proposal={proposal}
              validation={validation}
              approvedDownload={approvedDownload}
              isExporting={isExporting}
              onExportReport={(fmt) => void handleExportReport(fmt)}
              onDownloadPatched={handleDownloadPatchedTemplate}
              onOpenRemediation={() => setActiveView('remediation')}
            />
          )}
        </main>
      </div>

      {/* Responsive Right-Side Vulnerability Detail Drawer */}
      <FindingDetailDrawer
        finding={inspectedFinding}
        isSelected={Boolean(inspectedFinding && selectedFindingIds.includes(inspectedFinding.id))}
        isRemediating={isRemediating}
        onClose={() => setInspectedFinding(null)}
        onToggleSelection={toggleFindingSelection}
        onProposeSingleFix={handleProposeSingleFix}
      />
    </div>
  )
}

export default App
