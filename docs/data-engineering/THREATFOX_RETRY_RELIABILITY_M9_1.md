
# M9.1 — ThreatFox API Retry Reliability

## Overview

ThreatForge M9.1 improves the reliability of ThreatFox intelligence
collection by adding bounded retry handling for transient API and
network failures.

The change was motivated by a real scheduled-ingestion failure
caused by a ChunkedEncodingError during the ThreatFox API request.

## Existing Ingestion Architecture

ThreatForge already has:

- ThreatFox and URLhaus collectors.
- A unified ingestion pipeline.
- A scheduled job runner with file locking.
- Process timeout and termination handling.
- A macOS launchd job registered as com.threatforge.ingestion.
- PostgreSQL ingestion-run tracking.

The launchd job currently runs in dry-run mode every six hours.
Automatic database writes have not been enabled.

## Retry Implementation

Updated file:

data-engineering/src/collectors/threatfox_collector.py

Retry policy:

- Maximum of three total request attempts.
- Exponential backoff delays of 1 and 2 seconds.
- Request timeout of 30 seconds per attempt.
- Retries for connection errors, timeouts, interrupted responses,
  and selected HTTP statuses: 429, 500, 502, 503 and 504.
- No retries for ordinary authentication/client errors,
  malformed JSON or invalid response structure.

Retries are implemented at the collector layer so existing
ThreatFox ingestion callers benefit without duplicating logic.

## Security and Safety

- No raw IOC data or API credentials are logged.
- Retry messages report safe failure categories.
- HTTP redirects remain disabled.
- Database writes still require an explicit --execute flag.
- Existing scheduled-job locking and timeout safeguards remain.

## Automated Validation

New test file:

data-engineering/tests/test_threatfox_collector_retries.py

Results:

- ThreatFox retry tests: 19 passed.
- Unified pipeline and scheduler tests: 28 passed.
- Total targeted tests: 47 passed, 0 failed.

All new retry tests use mocked HTTP responses and simulated
retry delays without contacting external APIs.

## Live Validation

A ThreatFox dry-run successfully retrieved an API response
containing 6,202 available records.

The pipeline selected five records:

- Normalized: 5
- Rejected: 0
- Database records modified: 0

The live run succeeded without needing a retry. Therefore,
retry failure and recovery behavior is supported by mocked
tests rather than a live network-failure experiment.

## Remaining M9 Work

- Improve source-specific failure visibility.
- Consider HTTP Retry-After and jittered backoff.
- Verify ongoing scheduler execution and monitoring.
- Enable controlled automatic ingestion writes.
- Build ingestion health API and SOC monitoring dashboard.
- Continue validating reliability under realistic workloads.
