import type { ScanSummary } from '../types/api'
import { MenuIcon, RefreshIcon, UploadCloudIcon } from './Icons'
import type { ActiveView } from './Sidebar'

const VIEW_TITLES: Record<ActiveView, string> = {
  'new-scan': 'New Scan',
  overview: 'Security Overview',
  findings: 'Security Findings',
  remediation: 'AI Remediation',
  resources: 'Resource Inventory',
  reports: 'Reports & Exports',
}

interface HeaderProps {
  activeView: ActiveView
  scan: ScanSummary | null
  isScanning: boolean
  onOpenMobileMenu: () => void
  onScanAnother: () => void
}

export function Header({
  activeView,
  scan,
  isScanning,
  onOpenMobileMenu,
  onScanAnother,
}: HeaderProps) {
  return (
    <header className="cg-topbar">
      <div className="cg-topbar-left">
        <button
          type="button"
          className="cg-icon-btn cg-mobile-only"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
        >
          <MenuIcon size={18} />
        </button>

        <div className="cg-topbar-heading">
          <h1 className="cg-topbar-title">{VIEW_TITLES[activeView]}</h1>
          {scan && (
            <div className="cg-topbar-scan-pill">
              <span className="cg-topbar-filename" title={scan.filename}>
                {scan.filename}
              </span>
              <span
                className={`cg-status-badge ${
                  scan.status === 'failed' ? 'cg-status-failed' : 'cg-status-ok'
                }`}
              >
                {scan.status}
              </span>
            </div>
          )}
        </div>
      </div>

      <div className="cg-topbar-actions">
        {scan && (
          <>
            <label htmlFor="template-upload" className="cg-btn cg-btn-secondary cg-btn-xs">
              <UploadCloudIcon size={14} />
              <span className="cg-hide-xs">Upload file</span>
            </label>
            <button
              type="button"
              className="cg-btn cg-btn-primary cg-btn-xs"
              onClick={onScanAnother}
              disabled={isScanning}
            >
              <RefreshIcon size={14} />
              Scan another file
            </button>
          </>
        )}
      </div>
    </header>
  )
}
