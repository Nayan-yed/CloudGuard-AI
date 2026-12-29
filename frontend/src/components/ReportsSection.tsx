import type {
  RemediationProposal,
  ReportFormat,
  ScanSummary,
  ValidateRemediationResponse,
} from '../types/api'
import {
  CheckCircleIcon,
  DownloadIcon,
  FileCodeIcon,
  FileTextIcon,
  LockIcon,
  WrenchIcon,
} from './Icons'

interface ReportsSectionProps {
  scan: ScanSummary
  proposal: RemediationProposal | null
  validation: ValidateRemediationResponse | null
  approvedDownload: boolean
  isExporting: boolean
  onExportReport: (format: ReportFormat) => void
  onDownloadPatched: () => void
  onOpenRemediation: () => void
}

export function ReportsSection({
  scan,
  proposal,
  validation,
  approvedDownload,
  isExporting,
  onExportReport,
  onDownloadPatched,
  onOpenRemediation,
}: ReportsSectionProps) {
  const canDownloadPatched = Boolean(proposal && validation && approvedDownload)

  return (
    <section className="cg-card" aria-label="Reports and exports">
      <div className="cg-section-header">
        <div>
          <div className="cg-title-with-icon">
            <FileTextIcon size={18} className="cg-accent-icon" />
            <h2>Reports &amp; Exports</h2>
          </div>
          <p className="cg-muted-text">
            Export findings and remediation metadata for <code>{scan.filename}</code>. All exported
            reports keep detected secrets masked.
          </p>
        </div>
        <span className="cg-count-chip">Scan {scan.id.slice(0, 8)}</span>
      </div>

      <div className="cg-reports-grid">
        <article className="cg-report-card">
          <div className="cg-report-icon">
            <FileTextIcon size={20} />
          </div>
          <h3>Markdown Security Report</h3>
          <p className="cg-muted-text">
            Human-readable summary of scan metadata, severity breakdown, findings, retrieved AWS
            references, and masked remediation diffs.
          </p>
          <div className="cg-report-meta">
            <code>cloudguard-report-{scan.id.slice(0, 8)}.md</code>
          </div>
          <button
            type="button"
            className="cg-btn cg-btn-primary cg-btn-sm"
            disabled={isExporting}
            onClick={() => onExportReport('markdown')}
          >
            <DownloadIcon size={14} />
            {isExporting ? 'Exporting...' : 'Export Markdown'}
          </button>
        </article>

        <article className="cg-report-card">
          <div className="cg-report-icon">
            <FileCodeIcon size={20} />
          </div>
          <h3>Structured JSON Report</h3>
          <p className="cg-muted-text">
            Machine-readable JSON payload containing scan metadata, parsed resources, normalized
            findings, and validation outcomes.
          </p>
          <div className="cg-report-meta">
            <code>cloudguard-report-{scan.id.slice(0, 8)}.json</code>
          </div>
          <button
            type="button"
            className="cg-btn cg-btn-secondary cg-btn-sm"
            disabled={isExporting}
            onClick={() => onExportReport('json')}
          >
            <DownloadIcon size={14} />
            {isExporting ? 'Exporting...' : 'Export JSON'}
          </button>
        </article>

        <article className="cg-report-card">
          <div className="cg-report-icon">
            {canDownloadPatched ? <CheckCircleIcon size={20} /> : <LockIcon size={20} />}
          </div>
          <h3>Patched CloudFormation Template</h3>
          <p className="cg-muted-text">
            {canDownloadPatched
              ? 'Your proposed patch passed re-scan validation and has been approved for download.'
              : proposal && validation
                ? 'Validation finished. Confirm the approval checkbox in Remediation to unlock download.'
                : proposal
                  ? 'A remediation proposal is ready. Run Validate Fix in Remediation before downloading.'
                  : 'Generate and validate an AI remediation patch first to export a patched template.'}
          </p>
          <div className="cg-report-meta">
            <code>{scan.filename.replace(/(\.[^.]+)$/, '.patched$1')}</code>
          </div>
          {canDownloadPatched ? (
            <button
              type="button"
              className="cg-btn cg-btn-primary cg-btn-sm"
              onClick={onDownloadPatched}
            >
              <DownloadIcon size={14} />
              Download Patched Template
            </button>
          ) : (
            <button
              type="button"
              className="cg-btn cg-btn-secondary cg-btn-sm"
              onClick={onOpenRemediation}
            >
              <WrenchIcon size={14} />
              Go to Remediation
            </button>
          )}
        </article>
      </div>
    </section>
  )
}
