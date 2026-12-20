
import { useEffect, useState } from 'react'

import { useAuth } from '../../auth/useAuth'
import { getIngestionHealth } from '../../services/ingestionHealthApi'

import type {
  IngestionHealthSnapshot,
  IngestionSourceHealth,
  RecentIngestionRun,
} from '../../types/ingestionHealth'

const numberFormatter = new Intl.NumberFormat('en-US')

const panelClass =
  'rounded-xl border border-[#29473E] bg-[#101B1F] shadow-[0_12px_35px_rgba(0,0,0,0.1)]'

const UTCFormatter = new Intl.DateTimeFormat('en-GB', {
  day: '2-digit',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  hour12: false,
  timeZone: 'UTC',
})

function formatNumber(value: number | null | undefined) {
  return numberFormatter.format(value ?? 0)
}

function formatUtc(value: string | null | undefined) {
  if (!value) return 'Not available'

  const date = new Date(value)

  if (Number.isNaN(date.getTime())) {
    return 'Not available'
  }

  return `${UTCFormatter.format(date)} UTC`
}

function formatAge(
  value: string | null | undefined,
  checkedAt: string,
) {
  if (!value) return 'Never'

  const timestamp = new Date(value).getTime()
  const checked = new Date(checkedAt).getTime()

  if (!Number.isFinite(timestamp) ||
      !Number.isFinite(checked)) {
    return 'Unknown'
  }

  const minutes = Math.max(
    0,
    Math.floor((checked - timestamp) / 60000),
  )

  if (minutes < 1) return 'Just now'
  if (minutes < 60) return `${minutes}m ago`

  const hours = Math.floor(minutes / 60)

  if (hours < 24) return `${hours}h ago`

  return `${Math.floor(hours / 24)}d ago`
}

function displayStatus(status: string) {
  return status.replaceAll('_', ' ').toUpperCase()
}

function statusColor(status: string) {
  switch (status.toLowerCase()) {
    case 'healthy':
    case 'completed':
    case 'success':
      return 'border-[#285C4A] bg-[#103126] text-[#72F2BD]'

    case 'failed':
    case 'stalled':
      return 'border-[#804347] bg-[#331C20] text-[#FF9EAB]'

    case 'stale':
    case 'degraded':
    case 'never_succeeded':
      return 'border-[#826238] bg-[#352718] text-[#F7C77E]'

    case 'running':
    case 'started':
      return 'border-[#37647B] bg-[#152B37] text-[#9BD9F2]'

    default:
      return 'border-[#46565B] bg-[#202B2F] text-[#B4C2C3]'
  }
}

function StatusBadge({ status }: { status: string }) {
  return (
    <span
      className={`inline-flex max-w-full items-center rounded-md border px-2.5 py-1 font-mono text-[10px] font-semibold tracking-[0.06em] ${statusColor(status)}`}
    >
      {displayStatus(status)}
    </span>
  )
}

function MetricCard({
  label,
  value,
  detail,
  accent = false,
}: {
  label: string
  value: string
  detail: string
  accent?: boolean
}) {
  return (
    <div className={`${panelClass} p-5`}>
      <p className="font-mono text-[10px] uppercase tracking-[0.16em] text-[#83A69A]">
        {label}
      </p>

      <p
        className={`mt-3 text-3xl font-semibold tracking-tight ${
          accent ? 'text-[#62E9B5]' : 'text-[#EFFCF7]'
        }`}
      >
        {value}
      </p>

      <p className="mt-2 text-xs text-[#82A59A]">
        {detail}
      </p>
    </div>
  )
}

function SourceCard({
  source,
  checkedAt,
}: {
  source: IngestionSourceHealth
  checkedAt: string
}) {
  return (
    <article className={`${panelClass} p-5`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] tracking-[0.14em] text-[#75BCA0]">
            INTELLIGENCE SOURCE
          </p>

          <h3 className="mt-2 text-lg font-semibold text-[#ECFFF5]">
            {source.sourceName}
          </h3>

          <p className="mt-1 text-xs text-[#8BA99F]">
            {source.isActive
              ? 'Source enabled'
              : 'Source disabled'}
          </p>
        </div>

        <StatusBadge status={source.healthStatus} />
      </div>

      <div className="mt-5 border-t border-[#29453D] pt-4">
        <p className="font-mono text-[10px] uppercase tracking-wider text-[#86A99D]">
          Stored observations
        </p>

        <p className="mt-1 text-3xl font-semibold text-[#E8FFF5]">
          {formatNumber(source.observationCount)}
        </p>
      </div>

      <dl className="mt-5 grid grid-cols-1 gap-4 text-xs sm:grid-cols-2">
        <div>
          <dt className="text-[#83A297]">
            Last successful ingestion
          </dt>
          <dd className="mt-1 font-medium text-[#E4F7EF]">
            {formatAge(
              source.lastSuccessfulIngestionUtc,
              checkedAt,
            )}
          </dd>
          <dd className="mt-1 font-mono text-[10px] text-[#799A8F]">
            {formatUtc(
              source.lastSuccessfulIngestionUtc,
            )}
          </dd>
        </div>

        <div>
          <dt className="text-[#83A297]">
            Latest ingestion run
          </dt>
          <dd className="mt-1 font-medium text-[#E4F7EF]">
            {source.latestRunId === null
              ? 'No runs'
              : `Run #${source.latestRunId}`}
          </dd>

          <dd className="mt-1">
            {source.latestRunStatus
              ? (
                <StatusBadge
                  status={source.latestRunStatus}
                />
              )
              : (
                <span className="text-[#799A8F]">
                  Not available
                </span>
              )}
          </dd>
        </div>
      </dl>

      <div className="mt-5 grid grid-cols-3 gap-2 border-t border-[#29453D] pt-4">
        {[
          {
            label: 'Received',
            value: source.latestRecordsReceived,
          },
          {
            label: 'Normalized',
            value: source.latestRecordsNormalized,
          },
          {
            label: 'Rejected',
            value: source.latestRecordsRejected,
          },
        ].map((metric) => (
          <div key={metric.label} className="min-w-0">
            <p className="text-[10px] text-[#85A79B]">
              {metric.label}
            </p>

            <p className="mt-1 font-mono text-lg text-[#E2FAEF]">
              {metric.value === null
                ? '—'
                : formatNumber(metric.value)}
            </p>
          </div>
        ))}
      </div>
    </article>
  )
}

function RunVolumeChart({
  runs,
}: {
  runs: RecentIngestionRun[]
}) {
  const ordered = [...runs].reverse()

  const maximum = Math.max(
    1,
    ...ordered.map(
      (run) => run.recordsReceived ?? 0,
    ),
  )

  if (ordered.length === 0) {
    return (
      <p className="py-12 text-center text-sm text-[#87A99D]">
        No ingestion runs available for the chart.
      </p>
    )
  }

  return (
    <div>
      <div className="flex flex-wrap gap-4 font-mono text-[10px] text-[#9DB9AD]">
        <span>
          <span className="mr-2 text-[#63E9B4]">■</span>
          Normalized
        </span>
        <span>
          <span className="mr-2 text-[#F28F91]">■</span>
          Rejected
        </span>
        <span>
          <span className="mr-2 text-[#47625A]">■</span>
          Other received
        </span>
      </div>

      <div
        role="img"
        aria-label="Received, normalized, and rejected volumes across the ten latest ingestion runs"
        className="mt-6 flex h-48 items-end justify-between gap-2 border-b border-[#345247] pb-2"
      >
        {ordered.map((run) => {
          const received = Math.max(
            0,
            run.recordsReceived ?? 0,
          )

          const normalized = Math.min(
            received,
            Math.max(
              0,
              run.recordsNormalized ?? 0,
            ),
          )

          const rejected = Math.min(
            received - normalized,
            Math.max(
              0,
              run.recordsRejected ?? 0,
            ),
          )

          const remaining = received - normalized - rejected

          const height = (received / maximum) * 100

          return (
            <div
              key={run.runId}
              className="flex min-w-0 flex-1 flex-col items-center justify-end gap-2"
              title={`Run #${run.runId} (${run.sourceName}): ${received} received, ${normalized} normalized, ${rejected} rejected`}
            >
              <div className="flex h-36 w-full max-w-9 items-end">
                <div
                  className="flex w-full flex-col justify-end overflow-hidden rounded-t-sm"
                  style={{ height: `${height}%` }}
                >
                  {remaining > 0 && (
                    <div
                      className="w-full bg-[#47625A]"
                      style={{
                        height: `${(remaining / received) * 100}%`,
                      }}
                    />
                  )}

                  {rejected > 0 && (
                    <div
                      className="w-full bg-[#F28F91]"
                      style={{
                        height: `${(rejected / received) * 100}%`,
                      }}
                    />
                  )}

                  {normalized > 0 && (
                    <div
                      className="w-full bg-[#51E9B5]"
                      style={{
                        height: `${(normalized / received) * 100}%`,
                      }}
                    />
                  )}
                </div>
              </div>

              <span className="font-mono text-[9px] text-[#84A69A]">
                #{run.runId}
              </span>
            </div>
          )
        })}
      </div>

      <p className="mt-3 text-xs leading-5 text-[#809E94]">
        Processing volume for the latest {ordered.length} runs,
        ordered from oldest to newest. These are processing
        counts, not counts of newly inserted observations.
      </p>
    </div>
  )
}

function RecentRunsTable({
  runs,
}: {
  runs: RecentIngestionRun[]
}) {
  if (runs.length === 0) {
    return (
      <p className="px-5 py-12 text-center text-sm text-[#87A99D]">
        No ingestion runs have been recorded.
      </p>
    )
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[820px] text-left text-xs">
        <thead className="border-b border-[#2C493F] bg-[#142621]">
          <tr className="font-mono text-[10px] uppercase tracking-wide text-[#89AB9D]">
            {[
              'Run',
              'Source',
              'Status',
              'Started (UTC)',
              'Received',
              'Normalized',
              'Rejected',
            ].map((heading) => (
              <th
                key={heading}
                scope="col"
                className="px-4 py-4 font-medium"
              >
                {heading}
              </th>
            ))}
          </tr>
        </thead>

        <tbody>
          {runs.map((run) => (
            <tr
              key={run.runId}
              className="border-b border-[#253A34] text-[#D5EDE2] last:border-0 hover:bg-[#162822]"
            >
              <td className="px-4 py-4 font-mono">
                #{run.runId}
              </td>

              <td className="px-4 py-4 font-medium">
                {run.sourceName}
              </td>

              <td className="px-4 py-4">
                <StatusBadge status={run.status} />
              </td>

              <td className="whitespace-nowrap px-4 py-4 font-mono text-[11px] text-[#99B9AA]">
                {formatUtc(run.startedAtUtc)}
              </td>

              <td className="px-4 py-4 font-mono">
                {run.recordsReceived === null
                  ? '—'
                  : formatNumber(run.recordsReceived)}
              </td>

              <td className="px-4 py-4 font-mono">
                {run.recordsNormalized === null
                  ? '—'
                  : formatNumber(run.recordsNormalized)}
              </td>

              <td className="px-4 py-4 font-mono">
                {run.recordsRejected === null
                  ? '—'
                  : formatNumber(run.recordsRejected)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function IngestionHealthPage() {
  const { getAccessToken } = useAuth()

  const [snapshot, setSnapshot] =
    useState<IngestionHealthSnapshot | null>(null)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [refreshKey, setRefreshKey] = useState(0)

  useEffect(() => {
    const controller = new AbortController()

    getIngestionHealth(
      getAccessToken,
      controller.signal,
    )
      .then((data) => {
        if (controller.signal.aborted) return

        if (!Array.isArray(data.sources) ||
            !Array.isArray(data.recentRuns)) {
          throw new Error(
            'Invalid ingestion health API response.',
          )
        }

        setSnapshot(data)
        setError(null)
        setLoading(false)
      })
      .catch((reason: unknown) => {
        if (controller.signal.aborted) return

        setError(
          reason instanceof Error
            ? reason.message
            : 'Unable to retrieve ingestion health.',
        )

        setLoading(false)
      })

    return () => controller.abort()
  }, [getAccessToken, refreshKey])

  // Refresh operational data once per minute while
  // this dashboard is mounted.
  useEffect(() => {
    const interval = window.setInterval(() => {
      setRefreshKey((key) => key + 1)
    }, 60_000)

    return () => window.clearInterval(interval)
  }, [])

  const sources = snapshot?.sources ?? []
  const runs = snapshot?.recentRuns ?? []

  const totalObservations = sources.reduce(
    (total, source) =>
      total + source.observationCount,
    0,
  )

  const healthySources = sources.filter(
    (source) =>
      source.isActive &&
      source.healthStatus === 'healthy',
  ).length

  const activeSources = sources.filter(
    (source) => source.isActive,
  ).length

  const recentFailures = runs.filter(
    (run) => run.status === 'failed',
  ).length

  const recentRejected = runs.reduce(
    (total, run) =>
      total + (run.recordsRejected ?? 0),
    0,
  )

  function refresh() {
    setLoading(true)
    setRefreshKey((key) => key + 1)
  }

  return (
    <section className="space-y-6 pb-10">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#66CFA9]">
            SOC OPERATIONS / INGESTION
          </p>

          <h1 className="mt-2 text-2xl font-semibold tracking-tight text-[#ECFFF5] sm:text-3xl">
            Ingestion Health
          </h1>

          <p className="mt-2 max-w-2xl text-sm leading-6 text-[#91B2A5]">
            Monitor intelligence collection health,
            freshness, source processing, and recent
            ingestion activity.
          </p>
        </div>

        <div className="flex flex-col items-start gap-2 sm:items-end">
          <button
            type="button"
            onClick={refresh}
            disabled={loading}
            className="rounded-md border border-[#377A60] bg-[#14382C] px-4 py-2.5 font-mono text-xs font-semibold text-[#ADFFE0] transition-colors hover:bg-[#1D4B3A] disabled:cursor-wait disabled:opacity-60"
          >
            {loading ? 'Refreshing...' : 'Refresh data'}
          </button>

          <span className="font-mono text-[10px] text-[#729889]">
            Auto-refresh: every 60 seconds
          </span>
        </div>
      </header>

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-[#81504B] bg-[#301E20] px-5 py-4"
        >
          <p className="font-mono text-xs font-semibold text-[#FFB3B4]">
            INGESTION HEALTH UNAVAILABLE
          </p>

          <p className="mt-2 text-xs leading-6 text-[#EFBCBC]">
            {error}
          </p>

          {snapshot && (
            <p className="mt-2 text-xs text-[#E4A2A5]">
              Showing the previous successful snapshot.
              Current source status may have changed.
            </p>
          )}
        </div>
      )}

      {loading && !snapshot && (
        <div
          role="status"
          className={`${panelClass} flex min-h-64 items-center justify-center gap-3`}
        >
          <span
            aria-hidden="true"
            className="h-5 w-5 animate-spin rounded-full border-2 border-[#355C4D] border-t-[#51E9B5]"
          />

          <span className="font-mono text-xs text-[#9EDAC1]">
            RETRIEVING INGESTION HEALTH...
          </span>
        </div>
      )}

      {snapshot && (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#29483E] bg-[#11231E] px-5 py-4">
            <div className="flex items-center gap-3">
              <span className="font-mono text-xs text-[#9FC5B4]">
                OVERALL STATUS
              </span>
              <StatusBadge status={snapshot.overallStatus} />
            </div>

            <span className="font-mono text-[10px] text-[#88A99B]">
              Snapshot: {formatUtc(snapshot.checkedAtUtc)}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              label="Stored observations"
              value={formatNumber(totalObservations)}
              detail="Across all registered sources"
              accent
            />

            <MetricCard
              label="Healthy sources"
              value={`${healthySources} / ${activeSources}`}
              detail="Active intelligence sources"
            />

            <MetricCard
              label="Recent failed runs"
              value={formatNumber(recentFailures)}
              detail={`Within latest ${runs.length} runs`}
            />

            <MetricCard
              label="Recent rejections"
              value={formatNumber(recentRejected)}
              detail={`Within latest ${runs.length} runs`}
            />
          </div>

          <section aria-labelledby="source-health-title">
            <div className="mb-4">
              <h2
                id="source-health-title"
                className="text-lg font-semibold text-[#E8FFF4]"
              >
                Intelligence Source Health
              </h2>

              <p className="mt-1 text-xs text-[#87A99B]">
                Source freshness is calculated by the backend.
                Stale threshold: 12 hours after the last
                successful ingestion.
              </p>
            </div>

            {sources.length === 0 ? (
              <div className={`${panelClass} p-10 text-center text-sm text-[#8EB0A3]`}>
                No intelligence sources are registered.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
                {sources.map((source) => (
                  <SourceCard
                    key={source.sourceId}
                    source={source}
                    checkedAt={snapshot.checkedAtUtc}
                  />
                ))}
              </div>
            )}
          </section>

          <section
            aria-labelledby="run-volume-title"
            className={`${panelClass} p-5`}
          >
            <h2
              id="run-volume-title"
              className="text-lg font-semibold text-[#E8FFF4]"
            >
              Recent Processing Trends
            </h2>

            <p className="mt-1 text-xs text-[#87A99B]">
              Processing throughput from the ten latest
              recorded ingestion runs.
            </p>

            <RunVolumeChart runs={runs} />
          </section>

          <section
            aria-labelledby="recent-runs-title"
            className={panelClass}
          >
            <div className="border-b border-[#29483E] px-5 py-5">
              <h2
                id="recent-runs-title"
                className="text-lg font-semibold text-[#E8FFF4]"
              >
                Recent Ingestion Runs
              </h2>

              <p className="mt-1 text-xs text-[#87A99B]">
                Latest source execution history and
                normalization outcomes.
              </p>
            </div>

            <RecentRunsTable runs={runs} />
          </section>

          <p className="text-xs leading-5 text-[#729588]">
            Health metrics describe the current PostgreSQL
            ingestion state. Successful execution does not
            guarantee complete coverage of upstream feeds.
          </p>
        </>
      )}
    </section>
  )
}
