
# M9.3 — Database-Aware Incremental Intelligence Ingestion

## Overview

ThreatForge M9.3 introduces database-aware incremental selection
for ThreatFox and URLhaus bulk intelligence ingestion.

The implementation prioritizes previously unseen source records
while periodically refreshing already ingested observations.

Existing normalization, persistence, ingestion-run tracking,
and observation-history mechanisms are reused.

## Problem

The original controlled batch and bulk pipelines selected
records using:

    records[:limit]

Repeated ingestion could therefore reprocess the same initial
records without making sufficient progress through available
intelligence.

PostgreSQL conflict handling prevented duplicate observation
identities but did not solve record-selection coverage.

## Implementation

### Incremental Selection Module

File:

data-engineering/src/processing/incremental_selection.py

Responsibilities:

- Extract source record identifiers using existing conventions.
- Query previously persisted observations in PostgreSQL.
- Prioritize unseen source records.
- Refresh the least recently processed known records.
- Deduplicate repeated source IDs within an API response.
- Enforce a maximum selected batch size of 1,000.
- Preserve database state during selection.

The selector uses the existing source record identity:

    (source_id, source_record_id)

### Processing Recency

Known records are ordered by:

    latest_ingestion_run_id

Older ingestion runs receive refresh priority.

When both unseen and known records are available, the selector
reserves approximately 20% of the batch for known-record
refreshes, where batch size permits.

This value represents processing recency, not a source-side
change timestamp.

### Bulk Ingestion Integration

Updated:

data-engineering/src/processing/ingest_bulk_intelligence.py

Added the optional:

    --incremental

execution mode.

Available modes:

- Default: existing first-N selection.
- --incremental: database-aware selection, no writes.
- --incremental --execute: database-aware selection with
  PostgreSQL persistence.

Incremental dry-runs read existing PostgreSQL state but
do not create ingestion runs or persist observations.

The existing --execute safeguard remains mandatory for writes.

### Existing Persistence Reuse

The implementation reuses the existing persistence actions:

- inserted
- updated
- unchanged

It also preserves ingestion-run lifecycle tracking,
normalization rejection handling, and source identity checks.

## Automated Validation

New tests:

- tests/test_incremental_selection.py
- tests/test_incremental_bulk_integration.py

Updated tests:

- tests/test_ingest_bulk_intelligence.py

Results:

- 34 targeted tests passed.
- 0 failures.

Tests cover source ID matching, unseen-record prioritization,
known-record refresh selection, batch limits, dry-run safety,
bulk integration, lifecycle calls, and sanitized failure handling.

## Live ThreatFox Validation

A read-only incremental preview selected:

- Unseen records: 16
- Known records: 4
- Normalized: 20
- Rejected: 0

Controlled execution:

- Run ID: 35
- Status: completed
- Received: 20
- Normalized: 20
- Inserted: 16
- Updated: 1
- Unchanged: 3
- Rejected: 0
- Database failures: 0

The PostgreSQL monitor confirmed that ThreatFox observation
count increased from 10,381 to 10,397.

## Live URLhaus Validation

A read-only incremental preview selected:

- Unseen records: 16
- Known records: 4
- Normalized: 20
- Rejected: 0

Controlled execution:

- Run ID: 34
- Status: completed
- Received: 20
- Normalized: 20
- Inserted: 16
- Updated: 0
- Unchanged: 4
- Rejected: 0
- Database failures: 0

The PostgreSQL monitor confirmed that URLhaus observation
count increased from 1,005 to 1,021.

## Verified Database State

After the controlled validation:

- ThreatFox observations: 10,397
- URLhaus observations: 1,021
- Total observations: 11,418
- Completed ingestion runs: 35

## Limitations

- Incremental selection applies to the bulk-ingestion path.
- The scheduled runner has not yet been switched to
  incremental bulk ingestion.
- The LaunchAgent remains in dry-run mode.
- There is no dedicated checkpoint table.
- Upstream API retention windows can limit available coverage.
- Fixed batch limits may not keep pace with incoming volume.
- The available API response may not include every historical
  record or metadata change.
- End-to-end historical coverage and observation-history
  persistence have not been independently audited here.

## Next Work

- Connect incremental ingestion to the scheduled pipeline.
- Validate source-level timeout and failure handling.
- Evaluate source arrival rates and appropriate batch sizes.
- Test unattended execution in dry-run mode.
- Enable controlled scheduled PostgreSQL writes.
- Verify successive automatic ingestion runs.
- Build the SOC ingestion health API and dashboard.
