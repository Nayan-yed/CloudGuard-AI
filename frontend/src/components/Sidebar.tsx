import type { ScanSummary } from '../types/api'
import {
  AlertTriangleIcon,
  FileTextIcon,
  LayersIcon,
  LayoutDashboardIcon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  ShieldIcon,
  UploadCloudIcon,
  WrenchIcon,
  XIcon,
} from './Icons'

export type ActiveView =
  | 'new-scan'
  | 'overview'
  | 'findings'
  | 'remediation'
  | 'resources'
  | 'reports'

interface SidebarProps {
  activeView: ActiveView
  collapsed: boolean
  mobileOpen: boolean
  scan: ScanSummary | null
  selectedCount: number
  hasProposal: boolean
  onSelectView: (view: ActiveView) => void
  onToggleCollapse: () => void
  onCloseMobile: () => void
}

export function Sidebar({
  activeView,
  collapsed,
  mobileOpen,
  scan,
  selectedCount,
  hasProposal,
  onSelectView,
  onToggleCollapse,
  onCloseMobile,
}: SidebarProps) {
  const hasCompletedScan = Boolean(scan && scan.status === 'completed')
  const hasAnyScan = Boolean(scan)

  const navItems: Array<{
    id: ActiveView
    label: string
    icon: typeof LayoutDashboardIcon
    disabled: boolean
    badge?: string | number
    badgeAccent?: boolean
  }> = [
    {
      id: 'overview',
      label: 'Overview',
      icon: LayoutDashboardIcon,
      disabled: !hasAnyScan,
    },
    {
      id: 'new-scan',
      label: 'New Scan',
      icon: UploadCloudIcon,
      disabled: false,
    },
    {
      id: 'findings',
      label: 'Findings',
      icon: AlertTriangleIcon,
      disabled: !hasCompletedScan,
      badge: hasCompletedScan ? scan?.finding_count : undefined,
    },
    {
      id: 'remediation',
      label: 'Remediation',
      icon: WrenchIcon,
      disabled: !hasCompletedScan,
      badge: hasProposal ? 'Active' : selectedCount > 0 ? selectedCount : undefined,
      badgeAccent: hasProposal || selectedCount > 0,
    },
    {
      id: 'resources',
      label: 'Resources',
      icon: LayersIcon,
      disabled: !hasAnyScan,
      badge: hasAnyScan ? scan?.resource_count : undefined,
    },
    {
      id: 'reports',
      label: 'Reports',
      icon: FileTextIcon,
      disabled: !hasCompletedScan,
    },
  ]

  function handleNavClick(view: ActiveView, disabled: boolean) {
    if (disabled) return
    onSelectView(view)
    onCloseMobile()
  }

  return (
    <>
      {mobileOpen && (
        <div
          className="cg-sidebar-backdrop"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}

      <aside
        className={`cg-sidebar ${collapsed ? 'cg-sidebar-collapsed' : ''} ${
          mobileOpen ? 'cg-sidebar-mobile-open' : ''
        }`}
        aria-label="Primary sidebar navigation"
      >
        <div className="cg-sidebar-top">
          <div className="cg-sidebar-brand">
            <span className="cg-brand-mark" aria-hidden="true">
              <ShieldIcon size={19} />
            </span>
            {!collapsed && (
              <div className="cg-sidebar-brand-text">
                <span className="cg-sidebar-title">CloudGuard AI</span>
                <span className="cg-sidebar-sub">IaC Security Platform</span>
              </div>
            )}
          </div>

          <button
            type="button"
            className="cg-icon-btn cg-desktop-only"
            onClick={onToggleCollapse}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <PanelLeftOpenIcon size={16} /> : <PanelLeftCloseIcon size={16} />}
          </button>

          <button
            type="button"
            className="cg-icon-btn cg-mobile-only"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
          >
            <XIcon size={16} />
          </button>
        </div>

        <nav className="cg-sidebar-nav" aria-label="Workspace sections">
          {navItems.map((item) => {
            const Icon = item.icon
            const isActive = activeView === item.id
            return (
              <button
                key={item.id}
                type="button"
                className={`cg-side-item ${isActive ? 'cg-side-item-active' : ''}`}
                disabled={item.disabled}
                aria-current={isActive ? 'page' : undefined}
                title={
                  collapsed
                    ? item.disabled
                      ? `${item.label} (run a scan first)`
                      : item.label
                    : item.disabled
                      ? 'Run a scan to unlock this view'
                      : undefined
                }
                onClick={() => handleNavClick(item.id, item.disabled)}
              >
                <Icon size={17} className="cg-side-icon" />
                {!collapsed && <span className="cg-side-label">{item.label}</span>}
                {!collapsed && item.badge !== undefined && (
                  <span
                    className={`cg-side-badge ${
                      item.badgeAccent ? 'cg-side-badge-accent' : ''
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            )
          })}
        </nav>

        <div className="cg-sidebar-footer">
          {!collapsed ? (
            scan ? (
              <div className="cg-side-scan-card">
                <div className="cg-side-scan-row">
                  <span className="cg-side-scan-label">Active Template</span>
                  <span
                    className={`cg-status-dot ${
                      scan.status === 'failed' ? 'cg-dot-failed' : 'cg-dot-ok'
                    }`}
                  />
                </div>
                <div className="cg-side-scan-name" title={scan.filename}>
                  {scan.filename}
                </div>
                <div className="cg-side-scan-meta">
                  {scan.resource_count} res &middot; {scan.finding_count} findings
                </div>
              </div>
            ) : (
              <div className="cg-side-scan-card cg-side-scan-empty">
                <span className="cg-side-scan-label">No Active Scan</span>
                <span className="cg-side-scan-meta">
                  Upload a YAML/JSON template or pick a sample to start.
                </span>
              </div>
            )
          ) : (
            <span
              className={`cg-status-dot ${
                !scan
                  ? 'cg-dot-idle'
                  : scan.status === 'failed'
                    ? 'cg-dot-failed'
                    : 'cg-dot-ok'
              }`}
              title={scan ? `${scan.filename} (${scan.status})` : 'No active scan'}
            />
          )}
        </div>
      </aside>
    </>
  )
}
