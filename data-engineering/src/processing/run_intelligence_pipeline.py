
"""
Unified Threat Intelligence Pipeline

Runs existing source-specific ingestion pipelines through
one controlled entry point.

- Dry-run by default.
- Explicit --execute required for database writes.
- Source isolation: failure in one source does not prevent other sources from running.
- Safe source-specific execution summaries.
- No raw IOC values, API responses or credentials logged.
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

MAX_BATCH_SIZE = 10

SOURCE_TIMEOUT_SECONDS = 120

FAILURE_CATEGORIES = {
    "failed": "source_process_failure",
    "timeout": "source_timeout",
    "execution_error": "source_execution_error",
}


def parse_arguments():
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
        "--execute",
        action="store_true",
        help="Enable database writes",
    )

    args = parser.parse_args()

    if not 1 <= args.limit <= MAX_BATCH_SIZE:
        parser.error("--limit must be between 1 and 10")

    if args.days < 1:
        parser.error("--days must be at least 1")

    return args


def build_command(source, limit, days, execute):
    """Build a controlled source-specific command."""

    script_name = SOURCE_SCRIPTS[source]
    script_path = PROCESSING_DIR / script_name

    command = [
        sys.executable,
        str(script_path),
        "--limit",
        str(limit),
    ]

    if source == "threatfox":
        command.extend(["--days", str(days)])

    if execute:
        command.append("--execute")

    return command


def run_source(source, limit, days, execute):
    """
    Run a source with a bounded timeout.

    Capture child output without displaying API payloads,
    exceptions, credentials or IOC values.

    Return only controlled execution metadata.
    """

    command = build_command(
        source=source,
        limit=limit,
        days=days,
        execute=execute,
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
    """
    Convert a known execution status into a safe category.

    A nonzero subprocess exit does not establish the
    root cause inside the ingestion script.
    """

    return FAILURE_CATEGORIES.get(status)


def print_pipeline_summary(results):
    """Print an operational summary without raw child output."""

    print("\n=== PIPELINE SUMMARY ===", flush=True)

    for result in results:
        print(
            f"{result['source']}: {result['status']}",
            flush=True,
        )

        category = get_failure_category(result["status"])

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
    elif succeeded > 0:
        overall_status = "DEGRADED"
    else:
        overall_status = "FAILED"

    print(f"\nSources attempted: {attempted}", flush=True)
    print(f"Sources succeeded: {succeeded}", flush=True)
    print(f"Sources failed: {failures}", flush=True)

    print(
        f"Overall status: {overall_status}",
        flush=True,
    )

    return failures


def main():
    args = parse_arguments()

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

    sources = list(dict.fromkeys(args.sources))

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

        result = run_source(
            source=source,
            limit=args.limit,
            days=args.days,
            execute=args.execute,
        )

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
