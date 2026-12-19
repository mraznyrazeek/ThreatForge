
"""
ThreatForge - Unified Threat Intelligence Pipeline

Runs ThreatFox and URLhaus ingestion through a controlled
orchestration entry point.

Execution modes:
- Legacy batch mode (default).
- Incremental bulk mode (--incremental-bulk).

Safety:
- Dry-run by default.
- Explicit --execute required for database writes.
- Source isolation: one failure does not skip another.
- Bounded source execution timeout.
- Sanitized source-level execution reporting.
- No raw IOC values, API responses or secrets logged.

The existing macOS scheduler remains in dry-run mode
until explicitly reconfigured.
"""

import argparse
import subprocess
import sys

from pathlib import Path


PROCESSING_DIR = Path(__file__).resolve().parent

SOURCE_SCRIPTS = {
    "threatfox": "ingest_threatfox_batch.py",
    "urlhaus": "ingest_urlhaus_batch.py",
}

BULK_SCRIPT = "ingest_bulk_intelligence.py"

MAX_BATCH_SIZE = 10
MAX_BULK_SIZE = 1000

SOURCE_TIMEOUT_SECONDS = 120

FAILURE_CATEGORIES = {
    "failed": "source_process_failure",
    "timeout": "source_timeout",
    "execution_error": "source_execution_error",
}


def parse_arguments():
    """Parse the unified pipeline's execution options."""

    parser = argparse.ArgumentParser(
        description="Run ThreatForge intelligence pipelines"
    )

    parser.add_argument(
        "--sources",
        nargs="+",
        choices=tuple(SOURCE_SCRIPTS),
        default=list(SOURCE_SCRIPTS),
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=5,
    )

    parser.add_argument(
        "--days",
        type=int,
        default=1,
        help="ThreatFox lookback period",
    )

    parser.add_argument(
        "--incremental-bulk",
        action="store_true",
        help=(
            "Use database-aware incremental bulk ingestion "
            "instead of the legacy batch pipelines"
        ),
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help="Enable PostgreSQL writes",
    )

    args = parser.parse_args()

    maximum = (
        MAX_BULK_SIZE
        if args.incremental_bulk
        else MAX_BATCH_SIZE
    )

    if not 1 <= args.limit <= maximum:
        parser.error(
            f"--limit must be between 1 and {maximum}"
        )

    if args.days < 1:
        parser.error("--days must be at least 1")

    if args.incremental_bulk and args.days > 7:
        parser.error(
            "Incremental bulk mode supports --days 1-7"
        )

    return args


def build_command(
    source,
    limit,
    days,
    execute,
    *,
    incremental_bulk=False,
):
    """
    Build an approved source command.

    Legacy mode preserves existing batch commands.

    Incremental bulk mode uses the tested bulk ingestion
    engine, selecting records using PostgreSQL state.
    """

    if source not in SOURCE_SCRIPTS:
        raise ValueError("Unsupported intelligence source")

    if incremental_bulk:
        script_path = PROCESSING_DIR / BULK_SCRIPT

        command = [
            sys.executable,
            str(script_path),
            "--source",
            source,
            "--limit",
            str(limit),
            "--incremental",
        ]

    else:
        script_path = (
            PROCESSING_DIR / SOURCE_SCRIPTS[source]
        )

        command = [
            sys.executable,
            str(script_path),
            "--limit",
            str(limit),
        ]

    if source == "threatfox":
        command.extend([
            "--days",
            str(days),
        ])

    if execute:
        command.append("--execute")

    return command


def run_source(
    source,
    limit,
    days,
    execute,
    *,
    incremental_bulk=False,
):
    """
    Run one intelligence source with a bounded timeout.

    Child output is captured but not forwarded.

    Only controlled execution metadata is returned.
    """

    command = build_command(
        source=source,
        limit=limit,
        days=days,
        execute=execute,
        incremental_bulk=incremental_bulk,
    )

    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=SOURCE_TIMEOUT_SECONDS,
        )

    except subprocess.TimeoutExpired:
        return {
            "source": source,
            "status": "timeout",
            "return_code": 1,
        }

    except OSError:
        return {
            "source": source,
            "status": "execution_error",
            "return_code": 1,
        }

    return {
        "source": source,
        "status": (
            "success"
            if result.returncode == 0
            else "failed"
        ),
        "return_code": result.returncode,
    }


def get_failure_category(status):
    """Map execution status to safe diagnostic metadata."""

    return FAILURE_CATEGORIES.get(status)


def print_pipeline_summary(results):
    """Report source outcomes without raw subprocess output."""

    print("\n=== PIPELINE SUMMARY ===", flush=True)

    for result in results:
        print(
            f"{result['source']}: {result['status']}",
            flush=True,
        )

        category = get_failure_category(
            result["status"]
        )

        if category is not None:
            print(
                f"  Failure category: {category}",
                flush=True,
            )

    attempted = len(results)

    succeeded = sum(
        result["status"] == "success"
        for result in results
    )

    failures = attempted - succeeded

    if failures == 0:
        overall_status = "HEALTHY"
    elif succeeded:
        overall_status = "DEGRADED"
    else:
        overall_status = "FAILED"

    print(
        f"\nSources attempted: {attempted}",
        flush=True,
    )
    print(
        f"Sources succeeded: {succeeded}",
        flush=True,
    )
    print(
        f"Sources failed: {failures}",
        flush=True,
    )
    print(
        f"Overall status: {overall_status}",
        flush=True,
    )

    return failures


def main():
    args = parse_arguments()

    incremental_bulk = getattr(
        args,
        "incremental_bulk",
        False,
    )

    print(
        "\n=== THREATFORGE UNIFIED INGESTION ===",
        flush=True,
    )

    print(
        "Mode: "
        + (
            "EXECUTE - PostgreSQL writes enabled"
            if args.execute
            else "DRY RUN - No database writes"
        ),
        flush=True,
    )

    print(
        "Pipeline strategy: "
        + (
            "INCREMENTAL BULK"
            if incremental_bulk
            else "LEGACY BATCH"
        ),
        flush=True,
    )

    sources = list(
        dict.fromkeys(args.sources)
    )

    print(
        f"Sources: {', '.join(sources)}",
        flush=True,
    )

    print(
        f"Maximum records per source: {args.limit}",
        flush=True,
    )

    results = []

    for source in sources:
        print(
            f"\nRunning source: {source}",
            flush=True,
        )

        arguments = {
            "source": source,
            "limit": args.limit,
            "days": args.days,
            "execute": args.execute,
        }

        # Preserve the existing run_source call contract
        # for legacy mode and its regression tests.
        if incremental_bulk:
            arguments["incremental_bulk"] = True

        result = run_source(**arguments)

        results.append(result)

        print(
            f"Status: {result['status']}",
            flush=True,
        )
        print(
            f"Exit code: {result['return_code']}",
            flush=True,
        )

    failures = print_pipeline_summary(results)

    if failures:
        print(
            "Pipeline completed with source failures.",
            flush=True,
        )
        return 2

    print(
        "All selected pipelines completed successfully.",
        flush=True,
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
