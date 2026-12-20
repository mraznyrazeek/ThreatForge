
using Npgsql;

namespace ThreatForge.Api.Services;

// --------------------------------------------------
// Response models
// --------------------------------------------------

public sealed record IngestionSourceHealth(
    long SourceId,
    string SourceName,
    bool IsActive,
    string HealthStatus,
    long ObservationCount,
    long? LatestRunId,
    string? LatestRunStatus,
    DateTimeOffset? LatestRunStartedAtUtc,
    DateTimeOffset? LatestRunCompletedAtUtc,
    DateTimeOffset? LastSuccessfulIngestionUtc,
    int? LatestRecordsReceived,
    int? LatestRecordsNormalized,
    int? LatestRecordsRejected
);

public sealed record RecentIngestionRun(
    long RunId,
    string SourceName,
    string Status,
    DateTimeOffset? StartedAtUtc,
    DateTimeOffset? CompletedAtUtc,
    int? RecordsReceived,
    int? RecordsNormalized,
    int? RecordsRejected
);

public sealed record IngestionHealthSnapshot(
    DateTimeOffset CheckedAtUtc,
    string OverallStatus,
    IReadOnlyList<IngestionSourceHealth> Sources,
    IReadOnlyList<RecentIngestionRun> RecentRuns
);

// --------------------------------------------------
// Service interface
// --------------------------------------------------

public interface IIngestionHealthService
{
    Task<IngestionHealthSnapshot> GetSnapshotAsync(
        CancellationToken cancellationToken = default
    );
}

// --------------------------------------------------
// PostgreSQL ingestion health service
// --------------------------------------------------

public sealed class IngestionHealthService
    : IIngestionHealthService
{
    private readonly NpgsqlDataSource _dataSource;

    private static readonly TimeSpan StaleAfter =
        TimeSpan.FromHours(12);

    private static readonly TimeSpan StalledAfter =
        TimeSpan.FromMinutes(30);

    public IngestionHealthService(
        NpgsqlDataSource dataSource)
    {
        _dataSource = dataSource;
    }

    // --------------------------------------------------
    // Source health query
    // --------------------------------------------------

    private const string SourceHealthSql = """
        WITH observation_totals AS
        (
            SELECT
                source_id,
                COUNT(*) AS observation_count
            FROM indicator_observations
            GROUP BY source_id
        )
        SELECT
            s.id,
            s.name,
            s.is_active,

            COALESCE(
                totals.observation_count,
                0
            ) AS observation_count,

            latest.id AS latest_run_id,
            latest.status AS latest_run_status,
            latest.started_at AS latest_started_at,
            latest.completed_at AS latest_completed_at,
            latest.records_received,
            latest.records_normalized,
            latest.records_rejected,

            successful.completed_at
                AS last_successful_at

        FROM intelligence_sources s

        LEFT JOIN observation_totals totals
            ON totals.source_id = s.id

        LEFT JOIN LATERAL
        (
            SELECT
                r.id,
                r.status,
                r.started_at,
                r.completed_at,
                r.records_received,
                r.records_normalized,
                r.records_rejected
            FROM ingestion_runs r
            WHERE r.source_id = s.id
            ORDER BY r.id DESC
            LIMIT 1
        ) latest ON TRUE

        LEFT JOIN LATERAL
        (
            SELECT r.completed_at
            FROM ingestion_runs r
            WHERE r.source_id = s.id
              AND r.status = 'completed'
              AND r.completed_at IS NOT NULL
            ORDER BY
                r.completed_at DESC,
                r.id DESC
            LIMIT 1
        ) successful ON TRUE

        ORDER BY s.name;
        """;

    // --------------------------------------------------
    // Recent ingestion history query
    // --------------------------------------------------

    private const string RecentRunsSql = """
        SELECT
            r.id,
            s.name,
            r.status,
            r.started_at,
            r.completed_at,
            r.records_received,
            r.records_normalized,
            r.records_rejected

        FROM ingestion_runs r

        INNER JOIN intelligence_sources s
            ON s.id = r.source_id

        ORDER BY r.id DESC

        LIMIT 10;
        """;

    // --------------------------------------------------
    // Main read-only health snapshot
    // --------------------------------------------------

    public async Task<IngestionHealthSnapshot>
        GetSnapshotAsync(
            CancellationToken cancellationToken = default)
    {
        var checkedAtUtc = DateTimeOffset.UtcNow;

        var sources = new List<IngestionSourceHealth>();

        var recentRuns = new List<RecentIngestionRun>();

        await using var connection =
            await _dataSource.OpenConnectionAsync(
                cancellationToken
            );

        // ------------------------------------------
        // Source-level health
        // ------------------------------------------

        await using (var command = new NpgsqlCommand(
            SourceHealthSql,
            connection))
        {
            await using var reader =
                await command.ExecuteReaderAsync(
                    cancellationToken
                );

            while (await reader.ReadAsync(
                cancellationToken))
            {
                var sourceId = reader.GetInt64(0);
                var sourceName = reader.GetString(1);

                var isActive =
                    !reader.IsDBNull(2) &&
                    reader.GetBoolean(2);

                var observationCount =
                    reader.GetInt64(3);

                long? latestRunId =
                    reader.IsDBNull(4)
                        ? null
                        : reader.GetInt64(4);

                string? latestRunStatus =
                    reader.IsDBNull(5)
                        ? null
                        : reader.GetString(5);

                var latestStartedAt =
                    ReadTimestamp(reader, 6);

                var latestCompletedAt =
                    ReadTimestamp(reader, 7);

                var lastSuccessfulAt =
                    ReadTimestamp(reader, 11);

                var healthStatus =
                    DetermineHealthStatus(
                        isActive,
                        latestRunStatus,
                        latestStartedAt,
                        lastSuccessfulAt,
                        checkedAtUtc
                    );

                sources.Add(
                    new IngestionSourceHealth(
                        SourceId: sourceId,
                        SourceName: sourceName,
                        IsActive: isActive,
                        HealthStatus: healthStatus,
                        ObservationCount: observationCount,
                        LatestRunId: latestRunId,
                        LatestRunStatus: latestRunStatus,
                        LatestRunStartedAtUtc:
                            latestStartedAt,
                        LatestRunCompletedAtUtc:
                            latestCompletedAt,
                        LastSuccessfulIngestionUtc:
                            lastSuccessfulAt,
                        LatestRecordsReceived:
                            ReadInteger(reader, 8),
                        LatestRecordsNormalized:
                            ReadInteger(reader, 9),
                        LatestRecordsRejected:
                            ReadInteger(reader, 10)
                    )
                );
            }
        }

        // ------------------------------------------
        // Recent ingestion runs
        // ------------------------------------------

        await using (var command = new NpgsqlCommand(
            RecentRunsSql,
            connection))
        {
            await using var reader =
                await command.ExecuteReaderAsync(
                    cancellationToken
                );

            while (await reader.ReadAsync(
                cancellationToken))
            {
                recentRuns.Add(
                    new RecentIngestionRun(
                        RunId: reader.GetInt64(0),
                        SourceName: reader.GetString(1),
                        Status: reader.GetString(2),
                        StartedAtUtc:
                            ReadTimestamp(reader, 3),
                        CompletedAtUtc:
                            ReadTimestamp(reader, 4),
                        RecordsReceived:
                            ReadInteger(reader, 5),
                        RecordsNormalized:
                            ReadInteger(reader, 6),
                        RecordsRejected:
                            ReadInteger(reader, 7)
                    )
                );
            }
        }

        // ------------------------------------------
        // Overall health status
        // ------------------------------------------

        var activeSources = sources
            .Where(source => source.IsActive)
            .ToList();

        string overallStatus;

        if (activeSources.Count == 0)
        {
            overallStatus = "no_active_sources";
        }
        else if (activeSources.All(
            source =>
                source.HealthStatus == "healthy"))
        {
            overallStatus = "healthy";
        }
        else
        {
            overallStatus = "degraded";
        }

        return new IngestionHealthSnapshot(
            CheckedAtUtc: checkedAtUtc,
            OverallStatus: overallStatus,
            Sources: sources,
            RecentRuns: recentRuns
        );
    }

    // --------------------------------------------------
    // Health classification
    // --------------------------------------------------

    private static string DetermineHealthStatus(
        bool isActive,
        string? latestRunStatus,
        DateTimeOffset? latestStartedAt,
        DateTimeOffset? lastSuccessfulAt,
        DateTimeOffset checkedAtUtc)
    {
        if (!isActive)
        {
            return "inactive";
        }

        if (latestRunStatus == "failed")
        {
            return "failed";
        }

        if (latestRunStatus is "running" or "started")
        {
            if (latestStartedAt.HasValue &&
                checkedAtUtc - latestStartedAt.Value >
                StalledAfter)
            {
                return "stalled";
            }

            return "running";
        }

        if (lastSuccessfulAt is null)
        {
            return "never_succeeded";
        }

        if (checkedAtUtc - lastSuccessfulAt.Value >
            StaleAfter)
        {
            return "stale";
        }

        if (latestRunStatus != "completed")
        {
            return "unknown";
        }

        return "healthy";
    }

    // --------------------------------------------------
    // PostgreSQL value readers
    // --------------------------------------------------

    private static int? ReadInteger(
        NpgsqlDataReader reader,
        int column)
    {
        return reader.IsDBNull(column)
            ? null
            : reader.GetInt32(column);
    }

    private static DateTimeOffset? ReadTimestamp(
        NpgsqlDataReader reader,
        int column)
    {
        if (reader.IsDBNull(column))
        {
            return null;
        }

        var timestamp =
            reader.GetDateTime(column);

        return new DateTimeOffset(
            timestamp.ToUniversalTime()
        );
    }
}
