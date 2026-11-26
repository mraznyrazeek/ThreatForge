
# M9.2 — Ingestion Monitoring and Failure Reporting

## Overview

ThreatForge M9.2 improves operational visibility across
automated threat intelligence collection.

The milestone extends existing monitoring and scheduler
components rather than introducing a separate monitoring system.

## Problem

Previously, the scheduled ingestion runner reported only
an overall status and process exit code.

When one intelligence source failed, the scheduler log
could not identify the affected source.

PostgreSQL ingestion-run monitoring also did not display
the approved failure categories already stored in
ingestion_runs.error_summary.

## Implementation

### 1. PostgreSQL Ingestion Monitoring

Updated:
- src/processing/monitor_ingestion.py

Improvements:
- Display approved failure categories for failed runs.
- Reject arbitrary database error text.
- Preserve read-only database monitoring.
- Preserve observation counts, run statistics and stale-run detection.

Supported failure categories:
- api_failure
- normalization_failure
- persistence_failure
- configuration_failure
- unexpected_failure

Unknown values are displayed as unclassified_failure.

### 2. Unified Pipeline Reporting

Updated:
- src/processing/run_intelligence_pipeline.py

Improvements:
- Source-specific execution summaries.
- Sources attempted, succeeded and failed.
- Overall HEALTHY, DEGRADED or FAILED classification.
- Controlled execution failure categories.

The pipeline continues processing independent sources when
another source fails.

A nonzero subprocess exit code is reported as
source_process_failure unless the runner has more specific
execution-level information.

### 3. Scheduled Ingestion Reporting

Updated:
- src/processing/run_scheduled_ingestion.py

Improvements:
- Capture unified pipeline output temporarily.
- Validate source names and statuses against an allowlist.
- Reject missing, duplicate, oversized and inconsistent reports.
- Print sanitized source-level execution summaries.
- Preserve the existing process exit code.

The scheduler does not print captured subprocess output directly.

Existing operational safeguards remain:
- Dry-run by default.
- Explicit --execute for PostgreSQL writes.
- Non-overlapping execution using file locking.
- Isolated process groups.
- Timeout and interruption handling.

### 4. Automated Tests

Updated:
- tests/test_run_scheduled_ingestion.py

Created:
- tests/test_scheduled_ingestion_reporting.py

Targeted validation:
- 49 tests passed.
- 0 failures.

Test coverage includes:
- Healthy execution.
- Partial source failure.
- Complete source failure.
- Source timeout and execution error categories.
- Malformed and inconsistent summaries.
- Duplicate source reports.
- Oversized reports.
- Sensitive subprocess output suppression.
- Existing scheduler and pipeline behavior.

### 5. Live Dry-Run Validation

The scheduled ingestion runner completed successfully.

Results:
- ThreatFox: SUCCESS
- URLhaus: SUCCESS
- Sources attempted: 2
- Sources succeeded: 2
- Sources failed: 0
- Overall status: HEALTHY
- Pipeline exit code: 0

No PostgreSQL writes were enabled.

## Current Limitations

- Dry-run scheduler executions are not persisted in ingestion_runs.
- Source-process failures do not yet identify the underlying
  API, normalization or persistence failure category.
- The scheduled summary currently expects ThreatFox and URLhaus.
- Monitoring remains command-line based rather than exposed
  through the SOC dashboard.
- Automatic PostgreSQL ingestion has not been activated.

## Next Milestone

M9.3 — Controlled Automated Ingestion Activation.

Priorities:
1. Verify launchd scheduling and environment configuration.
2. Validate the PostgreSQL execution path and source health.
3. Enable controlled scheduled ingestion writes.
4. Verify run history, deduplication and observation tracking.
5. Prepare ingestion health data for the SOC dashboard.
