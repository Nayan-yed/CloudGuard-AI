import type {
  FindingsResponse,
  RemediationProposal,
  ReportFormat,
  ReportResponse,
  ScanSummary,
  ValidateRemediationRequest,
  ValidateRemediationResponse,
} from '../types/api'

export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.replace(/\/$/, '') || 'http://127.0.0.1:8000'

export class ApiError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function parseErrorMessage(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as { detail?: unknown }
    if (typeof body.detail === 'string' && body.detail.trim()) {
      return body.detail
    }
  } catch {
    // Fallback to HTTP status text if body is not JSON
  }
  return `Request failed with status ${response.status}`
}

export async function uploadTemplate(file: File): Promise<ScanSummary> {
  const formData = new FormData()
  formData.append('file', file)

  const response = await fetch(`${API_BASE_URL}/api/scans`, {
    method: 'POST',
    body: formData,
  })

  if (!response.ok) {
    throw new ApiError(await parseErrorMessage(response), response.status)
  }

  return (await response.json()) as ScanSummary
}

export async function getScan(scanId: string): Promise<ScanSummary> {
  const response = await fetch(`${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}`)
  if (!response.ok) {
    throw new ApiError(await parseErrorMessage(response), response.status)
  }
  return (await response.json()) as ScanSummary
}

export async function getFindings(scanId: string): Promise<FindingsResponse> {
  const response = await fetch(
    `${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}/findings`,
  )
  if (!response.ok) {
    throw new ApiError(await parseErrorMessage(response), response.status)
  }
  return (await response.json()) as FindingsResponse
}

export async function proposeRemediation(
  scanId: string,
  findingIds: string[],
): Promise<RemediationProposal> {
  const response = await fetch(
    `${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}/remediate`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ finding_ids: findingIds }),
    },
  )
  if (!response.ok) {
    throw new ApiError(await parseErrorMessage(response), response.status)
  }
  return (await response.json()) as RemediationProposal
}

export async function validateRemediation(
  scanId: string,
  payload: ValidateRemediationRequest,
): Promise<ValidateRemediationResponse> {
  const response = await fetch(
    `${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}/validate-remediation`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
  )
  if (!response.ok) {
    throw new ApiError(await parseErrorMessage(response), response.status)
  }
  return (await response.json()) as ValidateRemediationResponse
}

export async function fetchReport(
  scanId: string,
  format: ReportFormat,
): Promise<ReportResponse> {
  const response = await fetch(
    `${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}/report?format=${encodeURIComponent(format)}`,
  )
  if (!response.ok) {
    throw new ApiError(await parseErrorMessage(response), response.status)
  }
  return (await response.json()) as ReportResponse
}

export async function fetchSampleFile(sampleName: string): Promise<File> {
  const response = await fetch(
    `${API_BASE_URL}/api/samples/${encodeURIComponent(sampleName)}`,
  )
  if (!response.ok) {
    throw new ApiError(await parseErrorMessage(response), response.status)
  }
  const text = await response.text()
  return new File([text], sampleName, { type: 'text/yaml' })
}
