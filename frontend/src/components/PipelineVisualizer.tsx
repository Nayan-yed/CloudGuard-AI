import type {
  RemediationProposal,
  ScanSummary,
  ValidateRemediationResponse,
} from '../types/api'
import { AlertTriangleIcon, CheckCircleIcon, SparklesIcon } from './Icons'

type StageState = 'idle' | 'running' | 'completed' | 'fallback' | 'unavailable' | 'failed'

interface PipelineStage {
  id: string
  title: string
  subtitle: string
  state: StageState
  stateLabel: string
}

interface PipelineVisualizerProps {
  scan: ScanSummary | null
  isScanning: boolean
  isRemediating: boolean
  isValidating: boolean
  proposal: RemediationProposal | null
  validation: ValidateRemediationResponse | null
}

export function PipelineVisualizer({
  scan,
  isScanning,
  isRemediating,
  isValidating,
  proposal,
  validation,
}: PipelineVisualizerProps) {
  const noticesText = (scan?.notices ?? []).join(' ').toLowerCase()
  const qdrantFallback = noticesText.includes('qdrant') || noticesText.includes('fallback')
  const llmUnavailable =
    noticesText.includes('ai analysis unavailable') ||
    noticesText.includes('llm') && noticesText.includes('unavailable')

  const stages: PipelineStage[] = [
    {
      id: 'parse',
      title: '1. Parse Template',
      subtitle: 'cfn-lint decoder',
      state: isScanning
        ? 'running'
        : !scan
          ? 'idle'
          : scan.resource_count > 0 || scan.status === 'completed'
            ? 'completed'
            : 'failed',
      stateLabel: isScanning
        ? 'Running'
        : !scan
          ? 'Ready'
          : `${scan.resource_count} resources`,
    },
    {
      id: 'scanners',
      title: '2. Static Scanners',
      subtitle: 'Checkov + cfn-lint',
      state: isScanning
        ? 'running'
        : !scan
          ? 'idle'
          : scan.status === 'failed'
            ? 'failed'
            : 'completed',
      stateLabel: isScanning
        ? 'Running'
        : !scan
          ? 'Ready'
          : scan.status === 'failed'
            ? 'Failed'
            : `${scan.finding_count} findings`,
    },
    {
      id: 'rag',
      title: '3. AWS Guidance RAG',
      subtitle: 'FastEmbed + Qdrant',
      state: isScanning
        ? 'running'
        : !scan
          ? 'idle'
          : scan.status === 'failed'
            ? 'idle'
            : qdrantFallback
              ? 'fallback'
              : 'completed',
      stateLabel: isScanning
        ? 'Running'
        : !scan
          ? 'Ready'
          : scan.status === 'failed'
            ? 'Skipped'
            : qdrantFallback
              ? 'Local fallback'
              : 'Retrieved',
    },
    {
      id: 'llm',
      title: '4. AI Analysis',
      subtitle: 'Secrets masked',
      state: isScanning
        ? 'running'
        : !scan
          ? 'idle'
          : scan.status === 'failed'
            ? 'idle'
            : llmUnavailable
              ? 'unavailable'
              : 'completed',
      stateLabel: isScanning
        ? 'Running'
        : !scan
          ? 'Ready'
          : scan.status === 'failed'
            ? 'Skipped'
            : llmUnavailable
              ? 'Unavailable'
              : 'Completed',
    },
    {
      id: 'fix',
      title: '5. Fix & Re-scan',
      subtitle: '4-rule validator',
      state:
        isRemediating || isValidating
          ? 'running'
          : validation
            ? validation.results.every((r) => r.status === 'resolved')
              ? 'completed'
              : 'fallback'
            : proposal
              ? 'fallback'
              : 'idle',
      stateLabel: isValidating
        ? 'Validating'
        : isRemediating
          ? 'Proposing'
          : validation
            ? `${validation.results.filter((r) => r.status === 'resolved').length}/${validation.results.length} resolved`
            : proposal
              ? 'Unvalidated'
              : 'On demand',
    },
  ]

  return (
    <div className="cg-pipeline" aria-label="Agentic security analysis pipeline">
      <div className="cg-pipeline-head">
        <div className="cg-title-with-icon">
          <SparklesIcon size={15} className="cg-accent-icon" />
          <h3>Agentic Security Analysis Pipeline</h3>
        </div>
        <span className="cg-pipeline-caption">
          Real execution state &middot; LangGraph scan &amp; remediation workflow
        </span>
      </div>

      <ol className="cg-pipeline-track">
        {stages.map((stage) => (
          <li key={stage.id} className={`cg-pipe-node cg-pipe-${stage.state}`}>
            <div className="cg-pipe-top">
              <span className="cg-pipe-indicator" aria-hidden="true">
                {stage.state === 'completed' ? (
                  <CheckCircleIcon size={13} />
                ) : stage.state === 'fallback' ||
                  stage.state === 'unavailable' ||
                  stage.state === 'failed' ? (
                  <AlertTriangleIcon size={13} />
                ) : stage.state === 'running' ? (
                  <span className="cg-pipe-spin" />
                ) : (
                  <span className="cg-pipe-dot" />
                )}
              </span>
              <span className="cg-pipe-state">{stage.stateLabel}</span>
            </div>
            <div className="cg-pipe-title">{stage.title}</div>
            <div className="cg-pipe-sub">{stage.subtitle}</div>
          </li>
        ))}
      </ol>
    </div>
  )
}
