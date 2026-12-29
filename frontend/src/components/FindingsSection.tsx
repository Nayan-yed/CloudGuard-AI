import { useMemo, useState } from 'react'
import type {
  Finding,
  FindingKind,
  FindingSource,
  ReportFormat,
  ScanSummary,
  Severity,
} from '../types/api'
import { getDisplayTitle, SEVERITIES, SEVERITY_RANK } from '../utils/findings'
import {
  CheckCircleIcon,
  ChevronRightIcon,
  DownloadIcon,
  SearchIcon,
  WrenchIcon,
} from './Icons'

type SortField = 'severity' | 'line' | 'resource'

interface FindingsSectionProps {
  scan: ScanSummary
  findings: Finding[]
  selectedFindingIds: string[]
  inspectedFindingId: string | null
  severityFilter: Severity | 'ALL'
  kindFilter: FindingKind | 'ALL'
  sourceFilter: FindingSource | 'ALL'
  isRemediating: boolean
  isScanning: boolean
  isExporting: boolean
  onSeverityFilterChange: (sev: Severity | 'ALL') => void
  onKindFilterChange: (kind: FindingKind | 'ALL') => void
  onSourceFilterChange: (src: FindingSource | 'ALL') => void
  onResetFilters: () => void
  onToggleSelection: (findingId: string) => void
  onToggleSelectAllVisible: (visibleIds: string[]) => void
  onInspectFinding: (finding: Finding) => void
  onProposeFix: () => void
  onExportReport: (format: ReportFormat) => void
}

export function FindingsSection({
  scan,
  findings,
  selectedFindingIds,
  inspectedFindingId,
  severityFilter,
  kindFilter,
  sourceFilter,
  isRemediating,
  isScanning,
  isExporting,
  onSeverityFilterChange,
  onKindFilterChange,
  onSourceFilterChange,
  onResetFilters,
  onToggleSelection,
  onToggleSelectAllVisible,
  onInspectFinding,
  onProposeFix,
  onExportReport,
}: FindingsSectionProps) {
  const [searchQuery, setSearchQuery] = useState('')
  const [sortBy, setSortBy] = useState<SortField>('severity')

  const securityCount = useMemo(
    () => findings.filter((f) => f.finding_kind === 'security').length,
    [findings],
  )
  const correctnessCount = useMemo(
    () => findings.filter((f) => f.finding_kind === 'correctness').length,
    [findings],
  )

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    const list = findings.filter((f) => {
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false
      if (kindFilter !== 'ALL' && f.finding_kind !== kindFilter) return false
      if (sourceFilter !== 'ALL' && !f.sources.includes(sourceFilter)) return false
      if (q) {
        const hay = [
          getDisplayTitle(f),
          f.title,
          f.category,
          f.resource_id ?? '',
          f.resource_type ?? '',
          ...(f.rule_ids.length > 0 ? f.rule_ids : [f.rule_id]),
        ]
          .join(' ')
          .toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })

    return [...list].sort((a, b) => {
      if (sortBy === 'line') {
        return (a.line ?? Number.MAX_SAFE_INTEGER) - (b.line ?? Number.MAX_SAFE_INTEGER)
      }
      if (sortBy === 'resource') {
        return (a.resource_id ?? '').localeCompare(b.resource_id ?? '')
      }
      if (a.finding_kind !== b.finding_kind) {
        return a.finding_kind === 'security' ? -1 : 1
      }
      return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
    })
  }, [findings, severityFilter, kindFilter, sourceFilter, searchQuery, sortBy])

  const visibleIds = useMemo(() => filteredFindings.map((f) => f.id), [filteredFindings])
  const allVisibleSelected =
    visibleIds.length > 0 && visibleIds.every((id) => selectedFindingIds.includes(id))

  const hasActiveFilter =
    severityFilter !== 'ALL' ||
    kindFilter !== 'ALL' ||
    sourceFilter !== 'ALL' ||
    searchQuery.trim() !== ''

  return (
    <section id="section-findings" className="cg-card" aria-label="Scan findings dashboard">
      <div className="cg-section-header">
        <div>
          <div className="cg-title-with-icon">
            <h2>Security Findings</h2>
            <span className="cg-count-chip">{scan.finding_count} total</span>
          </div>
          <p className="cg-muted-text">
            {securityCount} security &middot; {correctnessCount} correctness &middot;{' '}
            {scan.resource_count} {scan.resource_count === 1 ? 'resource' : 'resources'} analyzed
          </p>
        </div>

        <div className="cg-header-actions">
          <button
            type="button"
            className="cg-btn cg-btn-primary cg-btn-sm"
            disabled={selectedFindingIds.length === 0 || isRemediating || isScanning}
            onClick={onProposeFix}
          >
            <WrenchIcon size={14} />
            {isRemediating
              ? 'Proposing fix...'
              : `Propose Fix (${selectedFindingIds.length} selected)`}
          </button>
          <button
            type="button"
            className="cg-btn cg-btn-secondary cg-btn-sm"
            disabled={isExporting}
            onClick={() => onExportReport('markdown')}
          >
            <DownloadIcon size={14} />
            Export Markdown
          </button>
          <button
            type="button"
            className="cg-btn cg-btn-secondary cg-btn-sm"
            disabled={isExporting}
            onClick={() => onExportReport('json')}
          >
            <DownloadIcon size={14} />
            Export JSON
          </button>
        </div>
      </div>

      {/* Interactive 6-Severity Distribution Cards */}
      <div className="cg-severity-grid" aria-label="Severity distribution">
        {SEVERITIES.map((sev) => {
          const count = scan.severity_counts[sev]
          const active = severityFilter === sev
          return (
            <button
              key={sev}
              type="button"
              aria-pressed={active}
              className={`cg-sev-tile cg-sev-${sev.toLowerCase()} ${active ? 'cg-sev-active' : ''}`}
              onClick={() => onSeverityFilterChange(active ? 'ALL' : sev)}
            >
              <span className="cg-sev-count">{count}</span>
              <span className="cg-sev-label">{sev}</span>
            </button>
          )
        })}
      </div>

      {/* Search, Filter & Sort Toolbar */}
      <div className="cg-toolbar">
        <label className="cg-search-box">
          <SearchIcon size={15} className="cg-search-icon" />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search findings, resources, or rule IDs..."
            aria-label="Search findings"
          />
        </label>

        <div className="cg-filters">
          <label className="cg-filter-group">
            <span>Severity</span>
            <select
              value={severityFilter}
              onChange={(e) => onSeverityFilterChange(e.target.value as Severity | 'ALL')}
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
              onChange={(e) => onKindFilterChange(e.target.value as FindingKind | 'ALL')}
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
              onChange={(e) => onSourceFilterChange(e.target.value as FindingSource | 'ALL')}
            >
              <option value="ALL">All sources</option>
              <option value="checkov">Checkov</option>
              <option value="cfn-lint">cfn-lint</option>
              <option value="llm">AI-suggested (LLM)</option>
            </select>
          </label>

          <label className="cg-filter-group">
            <span>Sort</span>
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as SortField)}
            >
              <option value="severity">Severity</option>
              <option value="line">Line number</option>
              <option value="resource">Resource ID</option>
            </select>
          </label>

          {hasActiveFilter && (
            <button
              type="button"
              className="cg-btn cg-btn-ghost cg-btn-sm"
              onClick={() => {
                setSearchQuery('')
                onResetFilters()
              }}
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {/* Findings Table or Empty State */}
      {findings.length === 0 ? (
        <div className="cg-alert cg-alert-ok cg-alert-flex">
          <CheckCircleIcon size={18} />
          <span>No security or correctness findings detected for this template.</span>
        </div>
      ) : filteredFindings.length === 0 ? (
        <div className="cg-empty-state">
          No findings match the current search or filter criteria.
        </div>
      ) : (
        <div className="cg-table-wrap">
          <table className="cg-table">
            <thead>
              <tr>
                <th className="cg-col-check">
                  <input
                    type="checkbox"
                    className="cg-checkbox"
                    checked={allVisibleSelected}
                    aria-label="Select all visible findings for remediation"
                    onChange={() => onToggleSelectAllVisible(visibleIds)}
                  />
                </th>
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
                const isSelected = selectedFindingIds.includes(finding.id)
                const isInspected = inspectedFindingId === finding.id
                return (
                  <tr
                    key={finding.id}
                    className={`${isInspected ? 'cg-row-expanded' : ''} ${
                      isSelected ? 'cg-row-selected' : ''
                    }`}
                  >
                    <td className="cg-col-check">
                      <input
                        type="checkbox"
                        className="cg-checkbox"
                        checked={isSelected}
                        aria-label={`Select ${getDisplayTitle(finding)} for remediation`}
                        onChange={() => onToggleSelection(finding.id)}
                      />
                    </td>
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
                      <button
                        type="button"
                        className="cg-finding-title-btn"
                        onClick={() => onInspectFinding(finding)}
                      >
                        {getDisplayTitle(finding)}
                      </button>
                      <div className="cg-finding-sources">
                        <span
                          className={`cg-verify-pill ${
                            finding.confirmed ? 'cg-verify-confirmed' : 'cg-verify-ai'
                          }`}
                        >
                          {finding.confirmed ? 'Confirmed' : 'AI-suggested'}
                        </span>
                        {finding.confidence === 'needs_review' && (
                          <span className="cg-verify-pill cg-verify-review">Needs review</span>
                        )}
                        {finding.sources.map((src) => (
                          <span key={src} className="cg-source-tag">
                            {src}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <code className="cg-wrap-code">{finding.resource_id ?? '—'}</code>
                      {finding.resource_type && (
                        <div className="cg-cell-sub">{finding.resource_type}</div>
                      )}
                    </td>
                    <td>{finding.line ?? '—'}</td>
                    <td>
                      <span className="cg-rule-count">
                        <code>{rules[0]}</code>
                        {rules.length > 1 && (
                          <span className="cg-more-rules">+{rules.length - 1}</span>
                        )}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="cg-details-toggle"
                        aria-expanded={isInspected}
                        onClick={() => onInspectFinding(finding)}
                      >
                        Show details <ChevronRightIcon size={13} />
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
