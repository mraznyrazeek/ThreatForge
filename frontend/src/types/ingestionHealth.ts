
export type IngestionHealthStatus =
  | 'healthy'
  | 'degraded'
  | 'stale'
  | 'failed'
  | 'stalled'
  | 'running'
  | 'inactive'
  | 'never_succeeded'
  | 'no_active_sources'
  | 'unknown'

export interface IngestionSourceHealth {
  sourceId: number
  sourceName: string
  isActive: boolean
  healthStatus: IngestionHealthStatus
  observationCount: number
  latestRunId: number | null
  latestRunStatus: string | null
  latestRunStartedAtUtc: string | null
  latestRunCompletedAtUtc: string | null
  lastSuccessfulIngestionUtc: string | null
  latestRecordsReceived: number | null
  latestRecordsNormalized: number | null
  latestRecordsRejected: number | null
}

export interface RecentIngestionRun {
  runId: number
  sourceName: string
  status: string
  startedAtUtc: string | null
  completedAtUtc: string | null
  recordsReceived: number | null
  recordsNormalized: number | null
  recordsRejected: number | null
}

export interface IngestionHealthSnapshot {
  checkedAtUtc: string
  overallStatus: IngestionHealthStatus
  sources: IngestionSourceHealth[]
  recentRuns: RecentIngestionRun[]
}
