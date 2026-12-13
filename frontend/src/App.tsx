import { useRef, useState } from 'react'
import type { ChangeEvent, DragEvent } from 'react'
import { API_BASE_URL, ApiError, fetchSampleFile, uploadTemplate } from './api/client'
import type { ScanSummary } from './types/api'
import './App.css'

const MAX_FILE_BYTES = 1_048_576
const SAMPLE_TEMPLATES = [
  { name: 'clean_s3_private.yaml', label: 'Private S3 Bucket (YAML)' },
  { name: 'clean_sg_iam.yaml', label: 'Security Group & IAM Role (YAML)' },
]

function App() {
  const [scan, setScan] = useState<ScanSummary | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [isUploading, setIsUploading] = useState(false)
  const [isDragging, setIsDragging] = useState(false)
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  async function handleFileUpload(file: File) {
    setError(null)

    if (file.size > MAX_FILE_BYTES) {
      setError('Uploaded file exceeds the 1 MB maximum size limit.')
      return
    }

    setIsUploading(true)
    try {
      const result = await uploadTemplate(file)
      setScan(result)
    } catch (err) {
      setScan(null)
      if (err instanceof ApiError) {
        setError(err.message)
      } else if (err instanceof Error) {
        setError(`Could not reach backend API (${err.message}). Make sure uvicorn is running on ${API_BASE_URL}.`)
      } else {
        setError('An unexpected error occurred while uploading the template.')
      }
    } finally {
      setIsUploading(false)
      if (fileInputRef.current) {
        fileInputRef.current.value = ''
      }
    }
  }

  function onFileInputChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    if (file) {
      void handleFileUpload(file)
    }
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault()
    setIsDragging(false)
    const file = event.dataTransfer.files?.[0]
    if (file) {
      void handleFileUpload(file)
    }
  }

  async function handleUseSample(sampleName: string) {
    setError(null)
    setIsUploading(true)
    try {
      const sampleFile = await fetchSampleFile(sampleName)
      const result = await uploadTemplate(sampleFile)
      setScan(result)
    } catch (err) {
      setScan(null)
      if (err instanceof ApiError) {
        setError(err.message)
      } else if (err instanceof Error) {
        setError(`Could not load sample template (${err.message}).`)
      } else {
        setError('Could not load sample template.')
      }
    } finally {
      setIsUploading(false)
    }
  }

  return (
    <div className="cg-page">
      <header className="cg-header">
        <div>
          <h1>CloudGuard AI</h1>
          <p className="cg-subtitle">
            Upload an AWS CloudFormation template (<code>.yaml</code>, <code>.yml</code>, or{' '}
            <code>.json</code>, up to 1 MB) to validate and inspect its resources.
          </p>
        </div>
      </header>

      <main className="cg-main">
        <section className="cg-card" aria-label="Template upload">
          <h2>Upload CloudFormation Template</h2>
          <div
            className={`cg-dropzone ${isDragging ? 'cg-dropzone-active' : ''}`}
            onDragOver={(e) => {
              e.preventDefault()
              setIsDragging(true)
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={onDrop}
          >
            <input
              ref={fileInputRef}
              id="template-upload"
              type="file"
              accept=".yaml,.yml,.json"
              onChange={onFileInputChange}
              disabled={isUploading}
              className="cg-file-input"
            />
            <label htmlFor="template-upload" className="cg-upload-button">
              {isUploading ? 'Parsing template...' : 'Choose template file'}
            </label>
            <p className="cg-drop-hint">
              or drag and drop a CloudFormation YAML/JSON file here (max 1 MB)
            </p>
          </div>

          <div className="cg-samples">
            <span className="cg-samples-label">Try a sample template:</span>
            {SAMPLE_TEMPLATES.map((sample) => (
              <span key={sample.name} className="cg-sample-group">
                <button
                  type="button"
                  className="cg-link-button"
                  disabled={isUploading}
                  onClick={() => void handleUseSample(sample.name)}
                >
                  {sample.label}
                </button>
                <a
                  href={`${API_BASE_URL}/api/samples/${encodeURIComponent(sample.name)}`}
                  target="_blank"
                  rel="noreferrer"
                  className="cg-raw-link"
                >
                  raw
                </a>
              </span>
            ))}
          </div>

          {error && (
            <div className="cg-error" role="alert">
              <strong>Upload error:</strong> {error}
            </div>
          )}
        </section>

        {scan && (
          <section className="cg-card" aria-label="Parsed resource summary">
            <div className="cg-summary-header">
              <div>
                <h2>Resource Summary</h2>
                <p className="cg-meta">
                  <strong>File:</strong> {scan.filename} &middot;{' '}
                  <strong>IaC Type:</strong> {scan.iac_type} &middot;{' '}
                  <strong>Status:</strong> <span className="cg-badge">{scan.status}</span>
                </p>
              </div>
              <div className="cg-stat">
                <span className="cg-stat-value">{scan.resource_count}</span>
                <span className="cg-stat-label">
                  {scan.resource_count === 1 ? 'Resource' : 'Resources'}
                </span>
              </div>
            </div>

            <p className="cg-scan-id">
              Scan ID: <code>{scan.id}</code>
            </p>

            <div className="cg-table-wrap">
              <table className="cg-table">
                <thead>
                  <tr>
                    <th>Logical ID</th>
                    <th>Resource Type</th>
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
                        <code>{resource.resource_type}</code>
                      </td>
                      <td>{resource.line ?? '—'}</td>
                      <td>
                        {resource.references.length > 0 ? (
                          resource.references.map((ref) => (
                            <code key={ref} className="cg-ref-pill">
                              {ref}
                            </code>
                          ))
                        ) : (
                          <span className="cg-muted">None</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>
    </div>
  )
}

export default App
