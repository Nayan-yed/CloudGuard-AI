import type { DragEvent, RefObject } from 'react'
import { API_BASE_URL } from '../api/client'
import { SAMPLE_TEMPLATES } from '../utils/findings'
import {
  ExternalLinkIcon,
  FileCodeIcon,
  LockIcon,
  ShieldIcon,
  SparklesIcon,
  UploadCloudIcon,
} from './Icons'

interface UploadHeroProps {
  compactMode: boolean
  isDragging: boolean
  isScanning: boolean
  error: string | null
  fileInputRef: RefObject<HTMLInputElement | null>
  onDragOver: (e: DragEvent<HTMLDivElement>) => void
  onDragLeave: () => void
  onDrop: (e: DragEvent<HTMLDivElement>) => void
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
    <section
      className={`cg-upload-wrapper ${compactMode ? 'cg-upload-inline' : 'cg-upload-hero'}`}
      aria-label="Template upload"
    >
      {!compactMode && (
        <div className="cg-hero-copy">
          <div className="cg-hero-eyebrow">
            <SparklesIcon size={14} />
            <span>Agentic RAG-Based IaC Vulnerability Analysis</span>
          </div>
          <h2 className="cg-hero-title">
            Detect, Explain, and Verify AWS CloudFormation Fixes
          </h2>
          <p className="cg-hero-desc">
            Upload a single CloudFormation template to run parallel Checkov &amp; cfn-lint
            scanning, grounded AWS documentation explanations, and 4-rule validated AI remediation.
          </p>
          <div className="cg-hero-trust">
            <span className="cg-trust-pill">
              <ShieldIcon size={14} /> Never deploys to AWS
            </span>
            <span className="cg-trust-pill">
              <LockIcon size={14} /> Secrets masked before LLM
            </span>
            <span className="cg-trust-pill">
              <FileCodeIcon size={14} /> Original file never overwritten
            </span>
          </div>
        </div>
      )}

      <div className="cg-card cg-glass-card">
        <div className="cg-card-head-row">
          <div>
            <h2>Upload CloudFormation Template</h2>
            <p className="cg-muted-text">
              Supports <code>.yaml</code>, <code>.yml</code>, and <code>.json</code> up to 1 MB.
            </p>
          </div>
          <div className="cg-format-badges">
            <span className="cg-format-pill">YAML</span>
            <span className="cg-format-pill">YML</span>
            <span className="cg-format-pill">JSON</span>
            <span className="cg-format-pill cg-format-limit">Max 1 MB</span>
          </div>
        </div>

        <div
          className={`cg-dropzone ${isDragging ? 'cg-dropzone-active' : ''}`}
          tabIndex={0}
          role="region"
          aria-label="Drop CloudFormation template here"
          onDragOver={onDragOver}
          onDragLeave={onDragLeave}
          onDrop={onDrop}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              fileInputRef.current?.click()
            }
          }}
        >
          <div className="cg-drop-icon">
            <UploadCloudIcon size={28} />
          </div>
          <p className="cg-drop-primary">
            Drag and drop your CloudFormation template here
          </p>
          <p className="cg-drop-hint">
            Intrinsic tags (<code>!Ref</code>, <code>!Sub</code>, <code>!GetAtt</code>) and line
            numbers are preserved automatically.
          </p>
          <label htmlFor="template-upload" className="cg-btn cg-btn-primary cg-drop-cta">
            {isScanning ? 'Scanning template...' : 'Choose template file'}
          </label>
        </div>

        {error && (
          <div className="cg-alert cg-alert-error" role="alert">
            <strong>Upload error:</strong> {error}
          </div>
        )}

        <div className="cg-samples">
          <div className="cg-samples-header">
            <span className="cg-samples-label">Sample CloudFormation Templates</span>
            <span className="cg-muted-text cg-small">
              Click any card to run a live scan, or inspect its source
            </span>
          </div>
          <div className="cg-sample-cards">
            {SAMPLE_TEMPLATES.map((sample) => (
              <div key={sample.name} className="cg-sample-card">
                <div className="cg-sample-card-top">
                  <span className="cg-sample-service">{sample.service}</span>
                  <span
                    className={`cg-sample-kind ${
                      sample.kind === 'clean' ? 'cg-sample-clean' : 'cg-sample-vuln'
                    }`}
                  >
                    {sample.kind === 'clean' ? 'Clean' : 'Vulnerable'}
                  </span>
                </div>
                <div className="cg-sample-title">{sample.label}</div>
                <p className="cg-sample-desc">{sample.summary}</p>
                <div className="cg-sample-card-actions">
                  <button
                    type="button"
                    className="cg-btn cg-btn-secondary cg-btn-xs"
                    disabled={isScanning}
                    onClick={() => onUseSample(sample.name)}
                  >
                    Scan template
                  </button>
                  <a
                    href={`${API_BASE_URL}/api/samples/${encodeURIComponent(sample.name)}`}
                    target="_blank"
                    rel="noreferrer"
                    className="cg-source-link"
                    aria-label={`View source for ${sample.label}`}
                  >
                    View source
                    <ExternalLinkIcon size={12} />
                  </a>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  )
}
