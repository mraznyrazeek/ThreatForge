
# M9.4 — SOC Ingestion Health Dashboard

## Status

Implemented and live data verified on December 20, 2026.

## Backend

Endpoint:
GET /api/v1/ingestion/health

Components:
- IngestionHealthService
- IngestionHealthController
- Service registration in Program.cs

Security:
- Keycloak JWT authentication
- IntelligenceRead authorization policy
- Analyst and administrator access
- Sanitized HTTP 503 error responses
- Dedicated PostgreSQL read-only role

Database:
- intelligence_sources
- ingestion_runs
- indicator_observations

## Frontend

Implemented the Ingestion Health module in the
existing React SOC application.

Features:
- Overall ingestion health
- Per-source status and freshness
- Stored observation counts
- Latest run information
- Received, normalized and rejected counts
- Recent ingestion history
- Processing volume visualization
- Failed-run visibility
- Manual refresh
- Automatic dashboard refresh every 60 seconds
- Loading, empty and error states
- Responsive layout

## Validation

- React production build passed
- ESLint passed
- 67 .NET tests passed
- Keycloak-authenticated browser access verified
- Live PostgreSQL response successfully rendered
- Both intelligence sources displayed correctly

## Verified Snapshot

Date: December 20, 2026

- Total observations: 14,342
- ThreatFox: 12,247 observations
- URLhaus: 2,095 observations
- Latest ThreatFox run: #40
- Latest URLhaus run: #41
- Recent failed runs: 0
- Recent rejected records: 0

Both sources were correctly classified as stale
because their last successful ingestion exceeded
the 12-hour freshness threshold.

## Operational Follow-Up

Investigate why the six-hour macOS LaunchAgent
has no newer successful ingestion visible.

This is an ingestion scheduling operational issue,
not a dashboard implementation failure.

## Limitations

- Health checks do not guarantee complete upstream
  intelligence coverage.
- Trends currently use the latest ten ingestion runs.
- The current freshness threshold is 12 hours.
- Historical source backlog measurement is not included.
- Database permission grants are managed separately
  from the Git repository.
