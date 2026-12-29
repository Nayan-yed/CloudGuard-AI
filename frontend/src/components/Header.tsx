import { RefreshIcon, ShieldIcon } from './Icons'
import type { ScanSummary } from '../types/api'

interface HeaderProps {
  scan: ScanSummary | null
  showUploadPanel: boolean
  isScanning: boolean
  hasProposal: boolean
  selectedCount: number
  onToggleUploadPanel: () => void
  onScanAnother: () => void
  onJumpToSection: (sectionId: string) => void
}

export function Header({
  scan,
  showUploadPanel,
  isScanning,
  hasProposal,
  selectedCount,
  onToggleUploadPanel,
  onScanAnother,
  onJumpToSection,
}: HeaderProps) {
  return (
    <header className="cg-header">
      <div className="cg-header-inner">
        <div className="cg-brand">
          <div className="cg-brand-mark">
            <ShieldIcon size={20} />
          </div>
          <div className="cg-brand-copy">
            <div className="cg-brand-row">
              <h1 className="cg-title">CloudGuard AI</h1>
              <span className="cg-env-pill">CloudFormation Security</span>
            </div>
            <p className="cg-subtitle">
              Checkov · cfn-lint · Qdrant RAG · LangGraph Remediation
            </p>
          </div>
        </div>

        {scan && (
          <nav className="cg-nav" aria-label="Workspace sections">
            {scan.status === 'completed' && (
              <button
                type="button"
                className="cg-nav-link"
                onClick={() => onJumpToSection('section-findings')}
              >
                Findings
                <span className="cg-nav-count">{scan.finding_count}</span>
              </button>
            )}
            {(hasProposal || selectedCount > 0) && scan.status === 'completed' && (
              <button
                type="button"
                className="cg-nav-link"
                onClick={() => onJumpToSection('section-remediation')}
              >
                Remediation
                {selectedCount > 0 && <span className="cg-nav-count">{selectedCount}</span>}
              </button>
            )}
            <button
              type="button"
              className="cg-nav-link"
              onClick={() => onJumpToSection('section-resources')}
            >
              Resources
              <span className="cg-nav-count">{scan.resource_count}</span>
            </button>
          </nav>
        )}

        <div className="cg-header-actions">
          {scan ? (
            <>
              <button
                type="button"
                className="cg-btn cg-btn-secondary cg-btn-sm"
                onClick={onToggleUploadPanel}
                disabled={isScanning}
              >
                {showUploadPanel ? 'Hide upload' : 'Switch template'}
              </button>
              <button
                type="button"
                className="cg-btn cg-btn-primary cg-btn-sm"
                onClick={onScanAnother}
                disabled={isScanning}
              >
                <RefreshIcon size={14} />
                Scan another file
              </button>
            </>
          ) : (
            <div className="cg-capability-pills" aria-label="Active engines">
              <span className="cg-cap-dot" />
              <span>Local Static + AI Engine</span>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}
