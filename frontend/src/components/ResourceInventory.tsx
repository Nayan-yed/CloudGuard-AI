import { useState } from 'react'
import type { ScanSummary } from '../types/api'
import { CheckIcon, CopyIcon, LayersIcon } from './Icons'

interface ResourceInventoryProps {
  scan: ScanSummary
  onCopyScanId: (scanId: string) => void
}

export function ResourceInventory({ scan, onCopyScanId }: ResourceInventoryProps) {
  const [copied, setCopied] = useState(false)

  function handleCopyId() {
    onCopyScanId(scan.id)
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1800)
  }

  return (
    <section id="section-resources" className="cg-card" aria-label="Resource inventory">
      <div className="cg-section-header">
        <div>
          <div className="cg-title-with-icon">
            <LayersIcon size={18} className="cg-accent-icon" />
            <h2>Resource Inventory</h2>
          </div>
          <p className="cg-muted-text">
            Parsed AWS CloudFormation logical IDs, resource types, line numbers, and references.
          </p>
        </div>
      </div>

      <div className="cg-summary-cards">
        <div className="cg-summary-tile">
          <span className="cg-summary-label">Resources</span>
          <strong className="cg-summary-value">{scan.resource_count}</strong>
        </div>
        <div className="cg-summary-tile">
          <span className="cg-summary-label">Template</span>
          <strong className="cg-summary-value cg-truncate" title={scan.filename}>
            {scan.filename}
          </strong>
        </div>
        <div className="cg-summary-tile">
          <span className="cg-summary-label">IaC Type</span>
          <strong className="cg-summary-value">{scan.iac_type}</strong>
        </div>
        <div className="cg-summary-tile">
          <span className="cg-summary-label">Scan ID</span>
          <div className="cg-id-row">
            <code className="cg-summary-id" title={scan.id}>
              {scan.id}
            </code>
            <button
              type="button"
              className="cg-icon-btn"
              aria-label="Copy scan ID"
              onClick={handleCopyId}
            >
              {copied ? <CheckIcon size={13} /> : <CopyIcon size={13} />}
            </button>
          </div>
        </div>
      </div>

      <div className="cg-table-wrap">
        <table className="cg-table">
          <thead>
            <tr>
              <th>Logical ID</th>
              <th>AWS Resource Type</th>
              <th>Line</th>
              <th>References</th>
            </tr>
          </thead>
          <tbody>
            {scan.resources.map((resource) => (
              <tr key={resource.logical_id}>
                <td>
                  <code>{resource.logical_id}</code>
                </td>
                <td>
                  <code className="cg-type-code">{resource.resource_type}</code>
                </td>
                <td>{resource.line ?? '—'}</td>
                <td>
                  {resource.references.length > 0 ? (
                    <div className="cg-rule-list">
                      {resource.references.map((ref) => (
                        <code key={ref}>{ref}</code>
                      ))}
                    </div>
                  ) : (
                    <span className="cg-muted-text">None</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}
