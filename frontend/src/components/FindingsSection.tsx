import { Fragment, useMemo, useState } from 'react'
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
  ChevronDownIcon,
  ChevronUpIcon,
  DownloadIcon,
  ExternalLinkIcon,
  SearchIcon,
  SparklesIcon,
  WrenchIcon,
} from './Icons'

type SortField = 'severity' | 'line' | 'resource'

interface FindingsSectionProps {
  scan: ScanSummary
  findings: Finding[]
  selectedFindingIds: string[]
  expandedIds: Record<string, boolean>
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
  onToggleDetails: (findingId: string) => void
  onProposeFix: () => void
  onExportReport: (format: ReportFormat) => void
}

export function FindingsSection({
  scan,
  findings,
  selectedFindingIds,
  expandedIds,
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
  onToggleDetails,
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
      // Default: security before correctness, then highest severity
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
                const isExpanded = Boolean(expandedIds[finding.id])
                const isSelected = selectedFindingIds.includes(finding.id)
                return (
                  <Fragment key={finding.id}>
                    <tr
                      className={`${isExpanded ? 'cg-row-expanded' : ''} ${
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
                        <code>{finding.resource_id ?? '—'}</code>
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
                          aria-expanded={isExpanded}
                          onClick={() => onToggleDetails(finding.id)}
                        >
                          {isExpanded ? (
                            <>
                              Hide details <ChevronUpIcon size={13} />
                            </>
                          ) : (
                            <>
                              Show details <ChevronDownIcon size={13} />
                            </>
                          )}
                        </button>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="cg-details-row">
                        <td colSpan={8}>
                          <div className="cg-detail-panel">
                            <div className="cg-detail-primary">
                              <div className="cg-detail-box">
                                <div className="cg-detail-heading">
                                  <SparklesIcon size={13} /> Explanation &amp; Security Context
                                </div>
                                {finding.explanation ? (
                                  <p className="cg-explanation-text">{finding.explanation}</p>
                                ) : (
                                  <p className="cg-muted-text">
                                    No AI explanation available for this finding.
                                  </p>
                                )}
                              </div>

                              {finding.references && finding.references.length > 0 && (
                                <div className="cg-detail-box">
                                  <div className="cg-detail-heading">
                                    Verified AWS Documentation Sources
                                  </div>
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
                                          <ExternalLinkIcon size={12} />
                                        </a>
                                        <span className="cg-ref-id">{ref.source_id}</span>
                                      </li>
                                    ))}
                                  </ul>
                                </div>
                              )}
                            </div>

                            <dl className="cg-details-grid">
                              <div>
                                <dt>Scanner message</dt>
                                <dd>{finding.title}</dd>
                              </div>
                              <div>
                                <dt>Category &amp; Confidence</dt>
                                <dd>
                                  <code>{finding.category}</code> &middot;{' '}
                                  <span className="cg-muted-text">{finding.confidence}</span>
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
  )
}
