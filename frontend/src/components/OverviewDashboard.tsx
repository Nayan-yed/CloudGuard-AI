import { useMemo } from 'react'
import type {
  Finding,
  RemediationProposal,
  ScanSummary,
  Severity,
  ValidateRemediationResponse,
} from '../types/api'
import { getDisplayTitle, SEVERITIES, SEVERITY_RANK } from '../utils/findings'
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckCircleIcon,
  CopyIcon,
  FileTextIcon,
  LayersIcon,
  ShieldIcon,
  WrenchIcon,
} from './Icons'
import { PipelineVisualizer } from './PipelineVisualizer'
import type { ActiveView } from './Sidebar'

interface OverviewDashboardProps {
  scan: ScanSummary
  findings: Finding[]
  selectedFindingIds: string[]
  isScanning: boolean
  isRemediating: boolean
  isValidating: boolean
  proposal: RemediationProposal | null
  validation: ValidateRemediationResponse | null
  onNavigate: (view: ActiveView) => void
  onFilterBySeverity: (severity: Severity) => void
  onInspectFinding: (finding: Finding) => void
  onToggleSelection: (findingId: string) => void
  onCopyScanId: (scanId: string) => void
}

export function OverviewDashboard({
  scan,
  findings,
  selectedFindingIds,
  isScanning,
  isRemediating,
  isValidating,
  proposal,
  validation,
  onNavigate,
  onFilterBySeverity,
  onInspectFinding,
  onToggleSelection,
  onCopyScanId,
}: OverviewDashboardProps) {
  const securityCount = useMemo(
    () => findings.filter((f) => f.finding_kind === 'security').length,
    [findings],
  )
  const correctnessCount = useMemo(
    () => findings.filter((f) => f.finding_kind === 'correctness').length,
    [findings],
  )
  const confirmedCount = useMemo(
    () => findings.filter((f) => f.confirmed).length,
    [findings],
  )
  const aiSuggestedCount = useMemo(
    () => findings.filter((f) => !f.confirmed).length,
    [findings],
  )

  const priorityFindings = useMemo(() => {
    return [...findings]
      .sort((a, b) => {
        if (a.finding_kind !== b.finding_kind) {
          return a.finding_kind === 'security' ? -1 : 1
        }
        return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
      })
      .slice(0, 5)
  }, [findings])

  const totalForBar = useMemo(
    () => SEVERITIES.reduce((sum, s) => sum + (scan.severity_counts[s] || 0), 0),
    [scan],
  )

  const remediationLabel = validation
    ? `${validation.results.filter((r) => r.status === 'resolved').length}/${validation.results.length} resolved`
    : proposal
      ? 'Proposed (unvalidated)'
      : selectedFindingIds.length > 0
        ? `${selectedFindingIds.length} selected`
        : 'Not started'

  return (
    <div className="cg-overview-stack">
      {/* Top KPI Cards (real backend metrics only) */}
      <section className="cg-kpi-grid" aria-label="Scan overview metrics">
        <div className="cg-kpi-card">
          <div className="cg-kpi-head">
            <span className="cg-kpi-label">Scan Status</span>
            <ShieldIcon size={15} className="cg-accent-icon" />
          </div>
          <div className="cg-kpi-value-row">
            <span
              className={`cg-status-badge ${
                scan.status === 'failed' ? 'cg-status-failed' : 'cg-status-ok'
              }`}
            >
              {scan.status}
            </span>
          </div>
          <div className="cg-kpi-sub" title={scan.filename}>
            {scan.filename}
          </div>
        </div>

        <div className="cg-kpi-card">
          <div className="cg-kpi-head">
            <span className="cg-kpi-label">Total Findings</span>
            <AlertTriangleIcon size={15} className="cg-warn-icon" />
          </div>
          <div className="cg-kpi-num">{scan.finding_count}</div>
          <div className="cg-kpi-sub">
            {securityCount} security &middot; {correctnessCount} correctness
          </div>
        </div>

        <div className="cg-kpi-card">
          <div className="cg-kpi-head">
            <span className="cg-kpi-label">Resources Parsed</span>
            <LayersIcon size={15} className="cg-accent-icon" />
          </div>
          <div className="cg-kpi-num">{scan.resource_count}</div>
          <div className="cg-kpi-sub">
            {confirmedCount} confirmed &middot; {aiSuggestedCount} AI-suggested
          </div>
        </div>

        <div className="cg-kpi-card">
          <div className="cg-kpi-head">
            <span className="cg-kpi-label">Remediation State</span>
            <WrenchIcon size={15} className="cg-accent-icon" />
          </div>
          <div className="cg-kpi-state-text">{remediationLabel}</div>
          <div className="cg-kpi-sub cg-kpi-id-row">
            <code>{scan.id.slice(0, 12)}...</code>
            <button
              type="button"
              className="cg-copy-mini"
              aria-label="Copy full scan ID"
              onClick={() => onCopyScanId(scan.id)}
            >
              <CopyIcon size={12} />
            </button>
          </div>
        </div>
      </section>

      {/* Agentic Security Analysis Pipeline */}
      <section className="cg-card">
        <PipelineVisualizer
          scan={scan}
          isScanning={isScanning}
          isRemediating={isRemediating}
          isValidating={isValidating}
          proposal={proposal}
          validation={validation}
        />
      </section>

      {/* Two-Column Overview: Severity Distribution + Priority Findings */}
      <div className="cg-overview-grid">
        <section className="cg-card" aria-label="Severity distribution breakdown">
          <div className="cg-section-header cg-section-header-tight">
            <div>
              <h2>Severity Distribution</h2>
              <p className="cg-muted-text">Click any severity tier to inspect matching findings.</p>
            </div>
          </div>

          {totalForBar > 0 ? (
            <div className="cg-dist-bar" role="img" aria-label="Proportional severity bar">
              {SEVERITIES.map((sev) => {
                const count = scan.severity_counts[sev] || 0
                if (count === 0) return null
                const pct = (count / totalForBar) * 100
                return (
                  <button
                    key={sev}
                    type="button"
                    className={`cg-dist-seg cg-dist-${sev.toLowerCase()}`}
                    style={{ width: `${pct}%` }}
                    title={`${sev}: ${count}`}
                    aria-label={`Filter ${sev} (${count})`}
                    onClick={() => onFilterBySeverity(sev)}
                  />
                )
              })}
            </div>
          ) : (
            <div className="cg-alert cg-alert-ok cg-alert-flex">
              <CheckCircleIcon size={16} />
              <span>Zero findings detected across all severity levels.</span>
            </div>
          )}

          <div className="cg-dist-list">
            {SEVERITIES.map((sev) => {
              const count = scan.severity_counts[sev] || 0
              const pct = totalForBar > 0 ? Math.round((count / totalForBar) * 100) : 0
              return (
                <button
                  key={sev}
                  type="button"
                  className="cg-dist-row"
                  onClick={() => onFilterBySeverity(sev)}
                >
                  <span className={`cg-pill cg-pill-${sev.toLowerCase()}`}>{sev}</span>
                  <span className="cg-dist-row-bar" aria-hidden="true">
                    <span
                      className={`cg-dist-row-fill cg-dist-${sev.toLowerCase()}`}
                      style={{ width: `${pct}%` }}
                    />
                  </span>
                  <span className="cg-dist-row-count">{count}</span>
                </button>
              )
            })}
          </div>

          <div className="cg-overview-quick-actions">
            <button
              type="button"
              className="cg-btn cg-btn-secondary cg-btn-sm"
              onClick={() => onNavigate('resources')}
            >
              <LayersIcon size={14} />
              Resources ({scan.resource_count})
            </button>
            <button
              type="button"
              className="cg-btn cg-btn-secondary cg-btn-sm"
              onClick={() => onNavigate('reports')}
            >
              <FileTextIcon size={14} />
              Export Reports
            </button>
          </div>
        </section>

        <section className="cg-card" aria-label="Priority findings">
          <div className="cg-section-header cg-section-header-tight">
            <div>
              <h2>Priority Findings</h2>
              <p className="cg-muted-text">
                Highest-severity issues detected in <code>{scan.filename}</code>.
              </p>
            </div>
            <button
              type="button"
              className="cg-btn cg-btn-ghost cg-btn-xs"
              onClick={() => onNavigate('findings')}
            >
              View all <ArrowRightIcon size={13} />
            </button>
          </div>

          {priorityFindings.length === 0 ? (
            <div className="cg-empty-state">
              No findings to triage. This template passed all configured checks.
            </div>
          ) : (
            <ul className="cg-priority-list">
              {priorityFindings.map((f) => {
                const isSelected = selectedFindingIds.includes(f.id)
                return (
                  <li key={f.id} className="cg-priority-item">
                    <input
                      type="checkbox"
                      className="cg-checkbox"
                      checked={isSelected}
                      aria-label={`Select ${getDisplayTitle(f)} for remediation`}
                      onChange={() => onToggleSelection(f.id)}
                    />
                    <div className="cg-priority-body">
                      <div className="cg-priority-top">
                        <span className={`cg-pill cg-pill-${f.severity.toLowerCase()}`}>
                          {f.severity}
                        </span>
                        <span
                          className={`cg-verify-pill ${
                            f.confirmed ? 'cg-verify-confirmed' : 'cg-verify-ai'
                          }`}
                        >
                          {f.confirmed ? 'Confirmed' : 'AI-suggested'}
                        </span>
                      </div>
                      <div className="cg-priority-title">{getDisplayTitle(f)}</div>
                      <div className="cg-priority-meta">
                        <code>{f.resource_id ?? 'Template'}</code>
                        {f.line !== null && <span>Line {f.line}</span>}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="cg-details-toggle"
                      onClick={() => onInspectFinding(f)}
                    >
                      Inspect
                    </button>
                  </li>
                )
              })}
            </ul>
          )}

          {selectedFindingIds.length > 0 && (
            <div className="cg-priority-footer">
              <button
                type="button"
                className="cg-btn cg-btn-primary cg-btn-sm"
                onClick={() => onNavigate('remediation')}
              >
                <WrenchIcon size={14} />
                Open Remediation ({selectedFindingIds.length} selected)
              </button>
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
