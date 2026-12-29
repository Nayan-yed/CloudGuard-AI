import { useMemo, useState } from 'react'
import type {
  Finding,
  RemediationProposal,
  ScanSummary,
  Severity,
  ValidateRemediationResponse,
} from '../types/api'
import { getDisplayTitle, SEVERITIES } from '../utils/findings'
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  LockIcon,
  ShieldIcon,
  WrenchIcon,
} from './Icons'

interface RemediationWorkspaceProps {
  scan: ScanSummary
  findings: Finding[]
  selectedFindingIds: string[]
  proposal: RemediationProposal | null
  validation: ValidateRemediationResponse | null
  approvedDownload: boolean
  isRemediating: boolean
  isValidating: boolean
  remediationError: string | null
  onToggleSelection: (findingId: string) => void
  onProposeFix: () => void
  onValidateFix: () => void
  onApprovalChange: (approved: boolean) => void
  onDownloadPatched: () => void
  onCopyTemplate: (text: string) => void
}

export function RemediationWorkspace({
  scan,
  findings,
  selectedFindingIds,
  proposal,
  validation,
  approvedDownload,
  isRemediating,
  isValidating,
  remediationError,
  onToggleSelection,
  onProposeFix,
  onValidateFix,
  onApprovalChange,
  onDownloadPatched,
  onCopyTemplate,
}: RemediationWorkspaceProps) {
  const [codeTab, setCodeTab] = useState<'diff' | 'template'>('diff')
  const [copiedCode, setCopiedCode] = useState(false)

  const beforeAfterSeverity = useMemo(() => {
    if (!validation) return null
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

  const diffStats = useMemo(() => {
    if (!proposal?.diff) return { added: 0, removed: 0 }
    let added = 0
    let removed = 0
    for (const line of proposal.diff.split('\n')) {
      if (line.startsWith('+') && !line.startsWith('+++')) added += 1
      else if (line.startsWith('-') && !line.startsWith('---')) removed += 1
    }
    return { added, removed }
  }, [proposal])

  const allResolved = Boolean(
    validation &&
      validation.results.length > 0 &&
      validation.results.every((r) => r.status === 'resolved'),
  )

  function handleCopy() {
    if (!proposal) return
    onCopyTemplate(codeTab === 'diff' ? proposal.diff : proposal.proposed_template)
    setCopiedCode(true)
    window.setTimeout(() => setCopiedCode(false), 1800)
  }

  return (
    <section
      id="section-remediation"
      className="cg-card cg-remediation-card"
      aria-label="AI remediation workspace"
    >
      <div className="cg-section-header">
        <div>
          <div className="cg-title-with-icon">
            <WrenchIcon size={18} className="cg-accent-icon" />
            <h2>AI Remediation Workspace</h2>
            {proposal && (
              <span
                className={`cg-status-badge ${
                  !validation
                    ? 'cg-status-pending'
                    : allResolved
                      ? 'cg-status-ok'
                      : 'cg-status-warn'
                }`}
              >
                {!validation
                  ? 'Proposed — Unvalidated'
                  : allResolved
                    ? 'Validated — Resolved'
                    : 'Validated — Review Required'}
              </span>
            )}
          </div>
          <p className="cg-muted-text">
            Select findings, inspect the masked code-review diff, and validate with Checkov &amp;
            cfn-lint before downloading. Original templates are never overwritten.
          </p>
        </div>

        <div className="cg-header-actions">
          <button
            type="button"
            className="cg-btn cg-btn-secondary cg-btn-sm"
            disabled={selectedFindingIds.length === 0 || isRemediating}
            onClick={onProposeFix}
          >
            <WrenchIcon size={14} />
            {isRemediating
              ? 'Proposing...'
              : proposal
                ? `Re-propose (${selectedFindingIds.length})`
                : `Propose Fix (${selectedFindingIds.length} selected)`}
          </button>

          {proposal && (
            <button
              type="button"
              className="cg-btn cg-btn-primary cg-btn-sm"
              disabled={isValidating}
              onClick={onValidateFix}
            >
              <ShieldIcon size={14} />
              {isValidating ? 'Re-scanning fix...' : 'Validate Fix'}
            </button>
          )}
        </div>
      </div>

      {/* 4-Step Workflow Indicator */}
      <ol className="cg-stepper" aria-label="Remediation workflow steps">
        <li className={`cg-step ${proposal ? 'cg-step-done' : 'cg-step-active'}`}>
          <span className="cg-step-num">1</span> Propose Fix
        </li>
        <li
          className={`cg-step ${
            proposal && !validation ? 'cg-step-active' : validation ? 'cg-step-done' : ''
          }`}
        >
          <span className="cg-step-num">2</span> Review Masked Diff
        </li>
        <li
          className={`cg-step ${
            isValidating ? 'cg-step-active' : validation ? 'cg-step-done' : ''
          }`}
        >
          <span className="cg-step-num">3</span> Validate (Re-scan)
        </li>
        <li
          className={`cg-step ${
            validation && approvedDownload
              ? 'cg-step-done'
              : validation
                ? 'cg-step-active'
                : ''
          }`}
        >
          <span className="cg-step-num">4</span> Approve &amp; Download
        </li>
      </ol>

      {/* Finding selector when no proposal yet */}
      {!proposal && !isRemediating && (
        <div className="cg-rem-picker">
          <div className="cg-detail-heading">
            Select Findings to Remediate ({selectedFindingIds.length} selected)
          </div>
          {findings.length === 0 ? (
            <p className="cg-muted-text">
              This template has no findings requiring remediation.
            </p>
          ) : (
            <ul className="cg-rem-finding-list">
              {findings.map((f) => {
                const checked = selectedFindingIds.includes(f.id)
                return (
                  <li key={f.id} className="cg-rem-finding-row">
                    <label className="cg-rem-finding-label">
                      <input
                        type="checkbox"
                        className="cg-checkbox"
                        checked={checked}
                        onChange={() => onToggleSelection(f.id)}
                      />
                      <span className={`cg-pill cg-pill-${f.severity.toLowerCase()}`}>
                        {f.severity}
                      </span>
                      <span className="cg-rem-finding-title">{getDisplayTitle(f)}</span>
                      <code className="cg-rem-finding-res">{f.resource_id ?? 'Template'}</code>
                    </label>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      )}

      {isRemediating && (
        <div className="cg-loading-card" role="status">
          <span className="cg-spinner" aria-hidden="true" />
          <div>
            <strong>Generating minimal remediation patch...</strong>
            <p className="cg-muted-text">
              Secrets are masked locally before calling the LLM; unrelated properties stay intact.
            </p>
          </div>
        </div>
      )}

      {remediationError && (
        <div className="cg-alert cg-alert-error cg-alert-flex" role="alert">
          <AlertTriangleIcon size={16} />
          <span>
            <strong>Remediation error:</strong> {remediationError}
          </span>
        </div>
      )}

      {proposal && (
        <div className="cg-remediation-body">
          <div className="cg-remediation-summary">
            <div className="cg-detail-heading">Summary &amp; Deployment Risks</div>
            <p className="cg-explanation-text">{proposal.summary}</p>
          </div>

          {/* Code-Review Diff / Template Viewer */}
          <div className="cg-code-panel">
            <div className="cg-code-toolbar">
              <div className="cg-tabs" role="tablist" aria-label="Remediation view">
                <button
                  type="button"
                  role="tab"
                  aria-selected={codeTab === 'diff'}
                  className={`cg-tab ${codeTab === 'diff' ? 'cg-tab-active' : ''}`}
                  onClick={() => setCodeTab('diff')}
                >
                  Unified Diff (Secrets Masked)
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={codeTab === 'template'}
                  className={`cg-tab ${codeTab === 'template' ? 'cg-tab-active' : ''}`}
                  onClick={() => setCodeTab('template')}
                >
                  Proposed Template
                </button>
              </div>
              <div className="cg-code-meta-actions">
                <span className="cg-diff-stat-add">+{diffStats.added}</span>
                <span className="cg-diff-stat-del">-{diffStats.removed}</span>
                <button
                  type="button"
                  className="cg-btn cg-btn-ghost cg-btn-xs"
                  onClick={handleCopy}
                >
                  {copiedCode ? <CheckIcon size={13} /> : <CopyIcon size={13} />}
                  {copiedCode ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>

            {codeTab === 'diff' ? (
              <div className="cg-diff-box" role="region" aria-label="Masked unified diff">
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
                      <span className="cg-line-no" aria-hidden="true">
                        {idx + 1}
                      </span>
                      <span className="cg-line-code">{line || ' '}</span>
                    </div>
                  )
                })}
              </div>
            ) : (
              <div
                className="cg-diff-box cg-code-preview"
                role="region"
                aria-label="Proposed CloudFormation template"
              >
                {proposal.proposed_template.split('\n').map((line, idx) => (
                  <div key={idx} className="cg-diff-line">
                    <span className="cg-line-no" aria-hidden="true">
                      {idx + 1}
                    </span>
                    <span className="cg-line-code">{line || ' '}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 4-Rule Validation Output */}
          {validation && (
            <div className="cg-validation-box" aria-label="Validation results">
              <div className="cg-detail-heading">4-Rule Re-Scan Validation</div>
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

          {/* Approval Gate & Download */}
          <div className="cg-download-bar">
            {!validation ? (
              <div className="cg-gate-locked">
                <LockIcon size={15} />
                <span>
                  Run <strong>Validate Fix</strong> before downloading the patched template. A
                  proposed patch is not confirmed until re-scanned.
                </span>
              </div>
            ) : (
              <>
                <label className="cg-approval-label">
                  <input
                    type="checkbox"
                    className="cg-checkbox"
                    checked={approvedDownload}
                    onChange={(e) => onApprovalChange(e.target.checked)}
                  />
                  <span>
                    I have reviewed the diff and understand that a passing re-scan does not
                    guarantee identical runtime behavior.
                  </span>
                </label>

                {validation.results.some((r) => r.status !== 'resolved') ? (
                  <p className="cg-approval-warning" role="alert">
                    <AlertTriangleIcon size={14} /> Warning: One or more selected findings are still
                    unresolved or need manual review.
                  </p>
                ) : (
                  <p className="cg-approval-ok">
                    <CheckCircleIcon size={14} /> All selected findings passed 4-rule validation.
                  </p>
                )}

                <button
                  type="button"
                  className="cg-btn cg-btn-primary"
                  disabled={!approvedDownload}
                  onClick={onDownloadPatched}
                >
                  <DownloadIcon size={15} />
                  Download Patched Template
                </button>
              </>
            )}
          </div>
        </div>
      )}
    </section>
  )
}
