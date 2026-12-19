
# M9.3.1 — Scheduled Incremental Ingestion Integration

## Overview

ThreatForge M9.3.1 connects database-aware incremental
intelligence ingestion to the existing scheduled pipeline.

Both ThreatFox and URLhaus can now run through the
same incremental bulk ingestion path, while preserving
the legacy batch execution mode.

## Architecture

Scheduled Ingestion Runner
    |
    v
Unified Intelligence Pipeline
    |
    +-- ThreatFox Incremental Bulk Ingestion
    |
    +-- URLhaus Incremental Bulk Ingestion
    |
    v
PostgreSQL Observation Lookup
    |
    v
Normalization and Optional Persistence

## Updated Components

### Unified Pipeline

File:
data-engineering/src/processing/run_intelligence_pipeline.py

Changes:

- Added --incremental-bulk.
- Preserved the existing legacy batch mode.
- Routes incremental requests to ingest_bulk_intelligence.py.
- Maintains source-level isolation.
- Preserves source execution timeouts.
- Reports sanitized source status information.
- Requires --execute for database writes.

### Scheduled Runner

File:
data-engineering/src/processing/run_scheduled_ingestion.py

Changes:

- Added --incremental-bulk.
- Supports bulk limits up to 1,000 records per source.
- Preserves the existing legacy batch limit of 10.
- Retains the non-overlapping job lock.
- Retains bounded execution and output capture.
- Retains safe source-level operational reporting.
- Retains dry-run as the default.
- Requires --execute for PostgreSQL writes.

## Operating Modes

### Legacy Batch Dry-Run

python data-engineering/src/processing/run_scheduled_ingestion.py \
  --limit 5 --days 1

### Incremental Bulk Dry-Run

python data-engineering/src/processing/run_scheduled_ingestion.py \
  --limit 20 --days 1 --incremental-bulk

This mode reads PostgreSQL observation history for
incremental selection but does not persist records.

### Incremental Bulk Execution

The following mode enables database writes and should
only be used after the activation safety checks:

python data-engineering/src/processing/run_scheduled_ingestion.py \
  --limit 20 --days 1 --incremental-bulk --execute

## Validation

Automated tests:

- test_incremental_scheduler_routing.py
- test_run_scheduled_ingestion.py
- test_run_intelligence_pipeline.py
- test_scheduled_ingestion_reporting.py

Result:

52 tests passed, 0 failures.

## Live End-to-End Dry-Run

Date: 2026-12-19

Command:

python data-engineering/src/processing/run_scheduled_ingestion.py \
  --limit 20 --days 1 --incremental-bulk

Observed results:

- ThreatFox: SUCCESS
- URLhaus: SUCCESS
- Sources attempted: 2
- Sources succeeded: 2
- Sources failed: 0
- Overall status: HEALTHY
- Exit code: 0
- PostgreSQL writes: disabled

## Safety State

The macOS LaunchAgent has not been modified.

The installed LaunchAgent remains configured to run
the existing legacy dry-run behavior.

Unattended PostgreSQL writes are not enabled.

## Remaining Work

1. Verify the installed LaunchAgent configuration.
2. Determine a sustainable per-source ingestion batch size.
3. Test incremental dry-run execution through launchd.
4. Verify logs, locking, timeouts and exit status.
5. Confirm automatic execution at the scheduled interval.
6. Enable scheduled writes only after safety checks pass.
7. Verify repeated ingestion and monitoring results.

## Limitations

- API response windows constrain available coverage.
- Fixed batch sizes may not keep pace with incoming data.
- Processing recency is based on ingestion-run identifiers.
- Scheduler success indicates successful source processes;
  it does not prove complete upstream data coverage.
- No unattended write execution has been validated yet.
