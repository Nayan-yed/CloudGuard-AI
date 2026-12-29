import { useEffect } from 'react'
import type { Finding } from '../types/api'
import { getDisplayTitle } from '../utils/findings'
import {
  CheckIcon,
  ExternalLinkIcon,
  SparklesIcon,
  WrenchIcon,
  XIcon,
} from './Icons'

interface FindingDetailDrawerProps {
  finding: Finding | null
  isSelected: boolean
  isRemediating: boolean
  onClose: () => void
  onToggleSelection: (findingId: string) => void
  onProposeSingleFix: (findingId: string) => void
}

export function FindingDetailDrawer({
  finding,
  isSelected,
  isRemediating,
  onClose,
  onToggleSelection,
  onProposeSingleFix,
}: FindingDetailDrawerProps) {
  useEffect(() => {
    if (!finding) return
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        onClose()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [finding, onClose])

  if (!finding) return null

  const rules = finding.rule_ids.length > 0 ? finding.rule_ids : [finding.rule_id]

  return (
    <div className="cg-drawer-root" role="dialog" aria-modal="true" aria-label="Vulnerability details">
      <div className="cg-drawer-backdrop" onClick={onClose} aria-hidden="true" />
      <aside className="cg-drawer-panel">
        <div className="cg-drawer-header">
          <div className="cg-drawer-badges">
            <span className={`cg-pill cg-pill-${finding.severity.toLowerCase()}`}>
              {finding.severity}
            </span>
            <span
              className={`cg-kind-pill ${
                finding.finding_kind === 'security'
                  ? 'cg-kind-security'
                  : 'cg-kind-correctness'
              }`}
            >
              {finding.finding_kind === 'security' ? 'Security' : 'Correctness'}
            </span>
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
          </div>
          <button
            type="button"
            className="cg-icon-btn"
            onClick={onClose}
            aria-label="Close vulnerability details"
          >
            <XIcon size={17} />
          </button>
        </div>

        <div className="cg-drawer-body">
          <h2 className="cg-drawer-title">{getDisplayTitle(finding)}</h2>

          <div className="cg-drawer-sources">
            {finding.sources.map((src) => (
              <span key={src} className="cg-source-tag">
                {src}
              </span>
            ))}
          </div>

          {/* Affected Resource Summary */}
          <div className="cg-drawer-meta-grid">
            <div className="cg-drawer-meta-item">
              <span className="cg-drawer-meta-label">Affected Resource</span>
              <code className="cg-wrap-code">{finding.resource_id ?? 'Template-level'}</code>
            </div>
            <div className="cg-drawer-meta-item">
              <span className="cg-drawer-meta-label">Source Line</span>
              <span>{finding.line !== null ? `Line ${finding.line}` : '—'}</span>
            </div>
            {finding.resource_type && (
              <div className="cg-drawer-meta-item cg-drawer-meta-wide">
                <span className="cg-drawer-meta-label">AWS Resource Type</span>
                <code className="cg-wrap-code">{finding.resource_type}</code>
              </div>
            )}
          </div>

          {/* RAG Explanation */}
          <div className="cg-detail-box">
            <div className="cg-detail-heading">
              <SparklesIcon size={13} /> Explanation &amp; Security Implications
            </div>
            {finding.explanation ? (
              <p className="cg-explanation-text">{finding.explanation}</p>
            ) : (
              <p className="cg-muted-text">
                No AI explanation available for this finding. Review the scanner message and rule
                identifiers below.
              </p>
            )}
          </div>

          {/* Verified AWS Documentation Sources */}
          <div className="cg-detail-box">
            <div className="cg-detail-heading">Verified AWS Documentation Sources</div>
            {finding.references && finding.references.length > 0 ? (
              <ul className="cg-ref-list">
                {finding.references.map((ref) => (
                  <li key={ref.source_id} className="cg-drawer-ref-item">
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
            ) : (
              <p className="cg-muted-text">No retrieved AWS documentation references attached.</p>
            )}
          </div>

          {/* Scanner & Rule Metadata */}
          <dl className="cg-drawer-dl">
            <div>
              <dt>Scanner message</dt>
              <dd className="cg-wrap-text">{finding.title}</dd>
            </div>
            <div>
              <dt>Category &amp; Confidence</dt>
              <dd>
                <code className="cg-wrap-code">{finding.category}</code> &middot;{' '}
                <span className="cg-muted-text">{finding.confidence}</span>
              </dd>
            </div>
            <div>
              <dt>All rule IDs ({rules.length})</dt>
              <dd className="cg-rule-list">
                {rules.map((r) => (
                  <code key={r} className="cg-wrap-code">
                    {r}
                  </code>
                ))}
              </dd>
            </div>
            {finding.evidence && (
              <div>
                <dt>Evaluated properties / path</dt>
                <dd className="cg-evidence-block">
                  <code className="cg-wrap-code">{finding.evidence}</code>
                </dd>
              </div>
            )}
          </dl>
        </div>

        <div className="cg-drawer-footer">
          <button
            type="button"
            className="cg-btn cg-btn-secondary cg-btn-sm"
            onClick={() => onToggleSelection(finding.id)}
          >
            {isSelected ? (
              <>
                <CheckIcon size={14} /> Selected for Fix
              </>
            ) : (
              'Select for Remediation'
            )}
          </button>
          <button
            type="button"
            className="cg-btn cg-btn-primary cg-btn-sm"
            disabled={isRemediating}
            onClick={() => onProposeSingleFix(finding.id)}
          >
            <WrenchIcon size={14} />
            {isRemediating ? 'Proposing...' : 'Propose Fix'}
          </button>
        </div>
      </aside>
    </div>
  )
}
