
# ThreatForge M9.3.3 — Automatic Ingestion Activation

## Status

Production LaunchAgent activated and first database-writing
execution verified on December 19, 2026.

The first naturally triggered six-hour execution remains
pending verification.

## Architecture

macOS launchd
  -> run_scheduled_ingestion.py
  -> run_intelligence_pipeline.py
  -> ingest_bulk_intelligence.py
     -> ThreatFox API
     -> URLhaus API
  -> PostgreSQL incremental selection
  -> normalization and persistence
  -> ingestion-run tracking and safe reporting

## Production Configuration

LaunchAgent label:
com.threatforge.ingestion

LaunchAgent file:
~/Library/LaunchAgents/com.threatforge.ingestion.plist

Database:
threatforge_db

Configuration:
- Strategy: incremental bulk
- Limit: 1,000 records per source
- ThreatFox lookback: 1 day
- StartInterval: 21,600 seconds (6 hours)
- RunAtLoad: false
- PostgreSQL writes: enabled (--execute)

The job uses the project virtual environment and writes
sanitized operational results to the existing runtime logs.

## Verification

### Automated Tests

Full data-engineering suite:

317 passed, 0 failed.

Command:

DB_NAME=threatforge_test_db \
python -m pytest data-engineering/tests -q

### Full-Capacity Manual Test

Both sources successfully processed 1,000 records each.

- ThreatFox ingestion run: #38
- URLhaus ingestion run: #39
- Both runs completed
- Zero normalization rejections
- Overall scheduled pipeline status: HEALTHY

### First Production LaunchAgent Execution

Date: December 19, 2026

Execution initiated using launchctl kickstart.

Observed:
- ThreatFox: SUCCESS
- URLhaus: SUCCESS
- Overall status: HEALTHY
- Exit code: 0
- Pipeline strategy: INCREMENTAL BULK
- Mode: EXECUTE

PostgreSQL:
- Run #40: ThreatFox, 1,000 normalized, 0 rejected
- Run #41: URLhaus, 1,000 normalized, 0 rejected

Observation counts before:
- ThreatFox: 11,447
- URLhaus: 2,021
- Total: 13,468

Observation counts after:
- ThreatFox: 12,247
- URLhaus: 2,095
- Total: 14,342

Net new stored observations: 874.

Some processed observations already existed. This monitoring
output does not distinguish metadata updates from unchanged
observations.

### Final launchd State

- State: not running (idle)
- Runs since service reload: 1
- Last exit code: 0

This verifies the triggered job completed successfully.
It does not yet verify a naturally timed execution.

## Operational Monitoring

Check the LaunchAgent:

launchctl print \
  "gui/$(id -u)/com.threatforge.ingestion"

Check safe execution logs:

tail -n 35 \
  data-engineering/.runtime/scheduler.stdout.log

Check PostgreSQL ingestion health:

python data-engineering/src/processing/monitor_ingestion.py

Healthy operation should include:
- Successful source status
- Exit code 0
- Completed ingestion runs
- Plausible received and normalized counts
- No unexpected failure growth

New-observation counts may vary between runs.

## Rollback

A copy of the previous incremental dry-run configuration
exists at:

~/Library/LaunchAgents/com.threatforge.ingestion.plist.before-automatic-writes.bak

To restore the previous configuration:

1. Verify no ingestion processes are running.
2. Unload the currently installed LaunchAgent.
3. Copy the backup over the current plist.
4. Validate the restored plist.
5. Bootstrap the restored LaunchAgent.

Commands:

DOMAIN="gui/$(id -u)"
TARGET="$DOMAIN/com.threatforge.ingestion"
PLIST="$HOME/Library/LaunchAgents/com.threatforge.ingestion.plist"
BACKUP="$PLIST.before-automatic-writes.bak"

launchctl bootout "$TARGET"
cp "$BACKUP" "$PLIST"
plutil -lint "$PLIST"
launchctl bootstrap "$DOMAIN" "$PLIST"

The backup restores the previous 20-record incremental
dry-run configuration without --execute.

Do not perform rollback while an ingestion process is
active unless deliberately handling a failed or stuck job.

## Limitations

- Requires the Mac and user LaunchAgent environment to
  be available.
- Not an always-on cloud ingestion service.
- Missed intervals can cause freshness gaps.
- Source API response limits can restrict coverage.
- 1,000 records per source is a processing limit, not
  a guarantee of complete source coverage.
- A successful process does not guarantee that every
  new upstream observation has been collected.
- No separate backlog or checkpoint table is implemented.
- Historical backfill remains outside this activation.

## Next Milestones

1. Verify a naturally scheduled six-hour execution.
2. Establish source freshness and backlog metrics.
3. Build the SOC ingestion health backend API.
4. Build the ingestion health dashboard.
5. Add operational alerting for stale or failed sources.
6. Evaluate always-on deployment requirements.


## December 21, 2026 — Calendar Scheduling Verification

### Configuration change

Replaced `StartInterval = 21600` with four daily
`StartCalendarInterval` entries in the local LaunchAgent.

Scheduled times (Mac local timezone):

- 00:00
- 06:00
- 12:00
- 18:00

Preserved execution settings:

- Database: `threatforge_db`
- Strategy: incremental bulk
- Limit: 1,000 records per source
- ThreatFox lookback: 1 day
- `RunAtLoad`: false
- PostgreSQL writes: enabled (`--execute`)

### Verification evidence

Plist validation: PASSED.

LaunchAgent reload: PASSED.

Four calendar event triggers registered: VERIFIED.

Manual production execution:
- December 20, 2026, 18:16:05 UTC
- ThreatFox: SUCCESS
- URLhaus: SUCCESS
- Exit code: 0

First automatic calendar execution:
- December 20, 2026, 18:30:00 UTC
- December 21, 2026, 00:00:00 Sri Lanka time
- Finished: 18:30:10 UTC
- Mode: EXECUTE
- ThreatFox: SUCCESS
- URLhaus: SUCCESS
- Sources succeeded: 2/2
- Overall status: HEALTHY
- Pipeline exit code: 0
- LaunchAgent execution count increased from 1 to 2
- Final LaunchAgent exit code: 0
- Scheduler stderr log: empty

### Verification conclusion

Calendar scheduling configuration: VERIFIED.

Manual execution after configuration change: VERIFIED.

First unattended calendar-triggered execution: VERIFIED.

Repeated long-term unattended operation: NOT YET VERIFIED.

Automatic recovery after Mac sleep: NOT YET VERIFIED.

Continuous ingestion while the Mac is unavailable:
NOT SUPPORTED by this local LaunchAgent.

The earlier six-hour StartInterval configuration and
pending-verification statements in this document represent
historical December 19 state, superseded by this update.

### Operational follow-up

Monitor scheduled executions and database freshness.

Test wake-after-sleep behavior separately.

Evaluate always-on server/cloud deployment as part of
the original production-readiness objectives.
