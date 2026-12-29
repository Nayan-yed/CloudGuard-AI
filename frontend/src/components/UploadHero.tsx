import type { DragEvent, RefObject } from 'react'
import { API_BASE_URL } from '../api/client'
import { SAMPLE_TEMPLATES } from '../utils/findings'
import type { AwsIconKey } from '../utils/findings'
import {
  AlertTriangleIcon,
  AwsEbsIcon,
  AwsIamIcon,
  AwsRdsIcon,
  AwsS3Icon,
  AwsSecretsIcon,
  AwsSgIcon,
  AwsStackIcon,
  ExternalLinkIcon,
  FileCodeIcon,
  LockIcon,
  ShieldIcon,
  SparklesIcon,
  UploadCloudIcon,
} from './Icons'

function renderAwsIcon(iconKey: AwsIconKey) {
  switch (iconKey) {
    case 's3':
      return <AwsS3Icon size={18} />
    case 'ebs':
      return <AwsEbsIcon size={18} />
    case 'rds':
      return <AwsRdsIcon size={18} />
    case 'iam':
      return <AwsIamIcon size={18} />
    case 'sg':
      return <AwsSgIcon size={18} />
    case 'secrets':
      return <AwsSecretsIcon size={18} />
    case 'stack':
      return <AwsStackIcon size={18} />
  }
}

interface UploadHeroProps {
  compactMode: boolean
  isDragging: boolean
  isScanning: boolean
  error: string | null
  fileInputRef: RefObject<HTMLInputElement | null>
  onDragOver: (event: DragEvent<HTMLDivElement>) => void
  onDragLeave: () => void
  onDrop: (event: DragEvent<HTMLDivElement>) => void
  onUseSample: (sampleName: string) => void
}

export function UploadHero({
  compactMode,
  isDragging,
  isScanning,
  error,
  fileInputRef,
  onDragOver,
  onDragLeave,
  onDrop,
  onUseSample,
}: UploadHeroProps) {
  return (
    <div className={compactMode ? 'cg-upload-compact-wrap' : 'cg-landing-wrap'}>
      {!compactMode && (
        <section className="cg-hero" aria-label="CloudGuard AI introduction">
          <div className="cg-hero-top-row">
            <div className="cg-hero-eyebrow">
              <SparklesIcon size={13} />
              <span>Static Analysis &middot; AWS Guidance RAG &middot; Verified Remediation</span>
            </div>
            <div className="cg-hero-trust">
              <span>
                <ShieldIcon size={13} /> Never deploys to AWS
              </span>
              <span>
                <LockIcon size={13} /> Secrets masked before LLM
              </span>
            </div>
          </div>
          <h2 className="cg-hero-title">
            Detect, explain &amp; verify fixes for{' '}
            <span className="cg-gradient-text">AWS CloudFormation</span> templates
          </h2>
          <p className="cg-hero-desc">
            Upload a YAML or JSON template to run Checkov and cfn-lint, retrieve verified AWS
            security guidance, inspect findings, and re-scan minimal patches before downloading.
          </p>
        </section>
      )}

      <section className="cg-card cg-upload-card" aria-label="Upload CloudFormation template">
        <div
          className={`cg-dropzone ${isDragging ? 'cg-dropzone-active' : ''}`}
          onDragOver={onDragOver}
          onDragLeave={onDragLeave}
          onDrop={onDrop}
          onClick={() => {
            if (!isScanning) fileInputRef.current?.click()
          }}
          role="button"
          tabIndex={0}
          aria-label="Drop or select a CloudFormation template file"
          onKeyDown={(e) => {
            if ((e.key === 'Enter' || e.key === ' ') && !isScanning) {
              e.preventDefault()
              fileInputRef.current?.click()
            }
          }}
        >
          <div className="cg-dropzone-icon" aria-hidden="true">
            <UploadCloudIcon size={24} />
          </div>
          <div className="cg-dropzone-copy">
            <h3 className="cg-dropzone-title">Drop a CloudFormation template or browse files</h3>
            <div className="cg-dropzone-meta">
              <span className="cg-meta-pill">
                <FileCodeIcon size={12} /> .yaml / .yml / .json
              </span>
              <span className="cg-meta-pill">Max 1 MB</span>
            </div>
          </div>
          <label
            htmlFor="template-upload"
            className="cg-btn cg-btn-primary cg-btn-sm"
            onClick={(e) => e.stopPropagation()}
          >
            {isScanning ? 'Scanning...' : 'Choose Template'}
          </label>
        </div>

        {error && (
          <div className="cg-alert cg-alert-error cg-alert-flex" role="alert">
            <AlertTriangleIcon size={16} />
            <span>
              <strong>Scan error:</strong> {error}
            </span>
          </div>
        )}
      </section>

      <section className="cg-samples-section" aria-label="Sample CloudFormation templates">
        <div className="cg-samples-header">
          <div>
            <h3>Sample CloudFormation Templates</h3>
            <p className="cg-muted-text">
              Run a live end-to-end scan on any vulnerable or clean AWS benchmark template.
            </p>
          </div>
          <span className="cg-samples-count">{SAMPLE_TEMPLATES.length} templates</span>
        </div>

        <div className="cg-sample-grid">
          {SAMPLE_TEMPLATES.map((sample) => (
            <article key={sample.name} className="cg-sample-card">
              <div className="cg-sample-card-top">
                <div className="cg-sample-service-wrap">
                  <span
                    className={`cg-aws-icon cg-aws-${sample.iconKey}`}
                    aria-hidden="true"
                  >
                    {renderAwsIcon(sample.iconKey)}
                  </span>
                  <span className="cg-sample-service">{sample.service}</span>
                </div>
                <span
                  className={`cg-sample-badge ${
                    sample.kind === 'clean' ? 'cg-sample-clean' : 'cg-sample-vuln'
                  }`}
                >
                  {sample.kind === 'clean' ? 'Clean' : 'Vulnerable'}
                </span>
              </div>
              <h4 className="cg-sample-title">{sample.label}</h4>
              <p className="cg-sample-summary">{sample.summary}</p>
              <div className="cg-sample-actions">
                <button
                  type="button"
                  className="cg-btn cg-btn-secondary cg-btn-xs"
                  disabled={isScanning}
                  onClick={() => onUseSample(sample.name)}
                >
                  Scan template
                </button>
                <a
                  className="cg-source-link"
                  href={`${API_BASE_URL}/api/samples/${sample.name}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  View source
                  <ExternalLinkIcon size={12} />
                </a>
              </div>
            </article>
          ))}
        </div>
      </section>
    </div>
  )
}
