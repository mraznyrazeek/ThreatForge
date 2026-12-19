
"""
ThreatForge - Safe Scheduled Ingestion Runner

Runs the unified threat intelligence pipeline as a
controlled macOS scheduled job.

Supported strategies:
- Legacy batch ingestion (default).
- Incremental bulk ingestion (--incremental-bulk).

Safety:
- Dry-run by default.
- Explicit --execute required for PostgreSQL writes.
- Prevents overlapping scheduled jobs.
- Runs the orchestrator in an isolated process group.
- Terminates process groups on timeout/interruption.
- Captures output temporarily.
- Reports only validated source-level metadata.
- Never forwards raw IOC values, API responses,
  credentials, or untrusted exception messages.
- Does not automatically modify stale ingestion runs.

Designed for macOS launchd.
"""

import argparse
import fcntl
import os
import re
import signal
import subprocess
import sys
import tempfile

from datetime import datetime, timezone
from pathlib import Path


PROCESSING_DIR = Path(__file__).resolve().parent
DATA_ENGINEERING_DIR = PROCESSING_DIR.parents[1]

ORCHESTRATOR = (
    PROCESSING_DIR / "run_intelligence_pipeline.py"
)

RUNTIME_DIR = DATA_ENGINEERING_DIR / ".runtime"
LOCK_FILE = RUNTIME_DIR / "ingestion.lock"

MAX_BATCH_SIZE = 10
MAX_BULK_SIZE = 1000

JOB_TIMEOUT_SECONDS = 300
TERMINATION_GRACE_SECONDS = 10
MAX_CAPTURE_BYTES = 16 * 1024

EXPECTED_SOURCES = (
    "threatfox",
    "urlhaus",
)

SOURCE_LABELS = {
    "threatfox": "ThreatFox",
    "urlhaus": "URLhaus",
}

FAILURE_CATEGORIES = {
    "failed": "source_process_failure",
    "timeout": "source_timeout",
    "execution_error": "source_execution_error",
}

SOURCE_RESULT_PATTERN = re.compile(
    r"(threatfox|urlhaus): "
    r"(success|failed|timeout|execution_error)"
)

SUMMARY_MARKER = "=== PIPELINE SUMMARY ==="


class JobInterrupted(Exception):
    """Raised when the scheduler receives a stop signal."""


def utc_now() -> str:
    """Return the current UTC time."""

    return datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )


def parse_arguments():
    """Parse and validate scheduled ingestion arguments."""

    parser = argparse.ArgumentParser(
        description="Run scheduled ThreatForge ingestion"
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
    )

    parser.add_argument(
        "--incremental-bulk",
        action="store_true",
        help=(
            "Enable database-aware incremental bulk "
            "selection through the unified pipeline"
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
            "Incremental bulk mode requires --days 1-7"
        )

    return args


def build_command(args):
    """
    Build the approved unified pipeline command.

    Existing legacy commands remain unchanged.

    Incremental bulk mode is explicitly enabled
    using --incremental-bulk.

    PostgreSQL writes remain separately guarded
    by --execute.
    """

    command = [
        sys.executable,
        str(ORCHESTRATOR),
        "--limit",
        str(args.limit),
        "--days",
        str(args.days),
    ]

    if getattr(args, "incremental_bulk", False):
        command.append("--incremental-bulk")

    if args.execute:
        command.append("--execute")

    return command


def print_safe_pipeline_summary(
    captured_output: bytes,
    return_code: int,
) -> None:
    """
    Print validated source results only.

    Never echo arbitrary orchestrator output.

    Missing, inconsistent, duplicate, or oversized
    reports are treated as unavailable.
    """

    unavailable_message = (
        "Source summary: unavailable "
        "(missing or invalid pipeline report)"
    )

    if not isinstance(captured_output, bytes):
        print(unavailable_message, flush=True)
        return

    if len(captured_output) > MAX_CAPTURE_BYTES:
        print(unavailable_message, flush=True)
        return

    lines = captured_output.decode(
        "utf-8",
        errors="replace",
    ).splitlines()

    try:
        marker_index = lines.index(SUMMARY_MARKER)
    except ValueError:
        print(unavailable_message, flush=True)
        return

    results = {}

    for line in lines[marker_index + 1:]:
        match = SOURCE_RESULT_PATTERN.fullmatch(line)

        if match is None:
            continue

        source, status = match.groups()

        if source in results:
            print(unavailable_message, flush=True)
            return

        results[source] = status

    if set(results) != set(EXPECTED_SOURCES):
        print(unavailable_message, flush=True)
        return

    succeeded = sum(
        status == "success"
        for status in results.values()
    )

    failed = len(EXPECTED_SOURCES) - succeeded

    if (return_code == 0) != (failed == 0):
        print(unavailable_message, flush=True)
        return

    if failed == 0:
        overall_status = "HEALTHY"
    elif succeeded > 0:
        overall_status = "DEGRADED"
    else:
        overall_status = "FAILED"

    print(
        "\n=== SCHEDULED SOURCE RESULTS ===",
        flush=True,
    )

    for source in EXPECTED_SOURCES:
        status = results[source]

        print(
            f"{SOURCE_LABELS[source]}: {status.upper()}",
            flush=True,
        )

        category = FAILURE_CATEGORIES.get(status)

        if category is not None:
            print(
                f"  Failure category: {category}",
                flush=True,
            )

    print(
        f"\nSources attempted: {len(EXPECTED_SOURCES)}",
        flush=True,
    )
    print(
        f"Sources succeeded: {succeeded}",
        flush=True,
    )
    print(
        f"Sources failed: {failed}",
        flush=True,
    )
    print(
        f"Overall status: {overall_status}",
        flush=True,
    )


def terminate_process_group(process):
    """
    Stop the orchestrator and descendant processes.

    The orchestrator starts in a new process session.
    Its child ingestion scripts inherit that session
    unless they deliberately detach.
    """

    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return

    try:
        process.wait(
            timeout=TERMINATION_GRACE_SECONDS
        )
    except subprocess.TimeoutExpired:
        pass

    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass

    process.wait()


def interruption_handler(signum, frame):
    """Interrupt the active scheduled job."""

    raise JobInterrupted()


def execute_pipeline(command):
    """
    Execute the pipeline with a process-group boundary.

    Preserve the existing (status, exit_code) contract.

    Capture stdout temporarily, then emit only validated
    source metadata after the process has finished.
    """

    previous_sigterm = signal.getsignal(signal.SIGTERM)
    previous_sigint = signal.getsignal(signal.SIGINT)

    process = None

    try:
        signal.signal(
            signal.SIGTERM,
            interruption_handler,
        )

        signal.signal(
            signal.SIGINT,
            interruption_handler,
        )

        with tempfile.TemporaryFile(mode="w+b") as output:
            process = subprocess.Popen(
                command,
                cwd=DATA_ENGINEERING_DIR,
                stdout=output,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )

            try:
                return_code = process.wait(
                    timeout=JOB_TIMEOUT_SECONDS
                )

            except subprocess.TimeoutExpired:
                terminate_process_group(process)
                return "timeout", 1

            output.seek(0)

            captured_output = output.read(
                MAX_CAPTURE_BYTES + 1
            )

            print_safe_pipeline_summary(
                captured_output,
                return_code,
            )

            if return_code == 0:
                return "success", 0

            return "failed", return_code

    except JobInterrupted:
        if process is not None:
            terminate_process_group(process)

        return "interrupted", 1

    except OSError:
        if process is not None:
            terminate_process_group(process)

        return "execution_error", 1

    finally:
        signal.signal(
            signal.SIGTERM,
            previous_sigterm,
        )

        signal.signal(
            signal.SIGINT,
            previous_sigint,
        )


def run_job(args) -> int:
    """Run one controlled, non-overlapping scheduled job."""

    RUNTIME_DIR.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    with LOCK_FILE.open("a+") as lock:
        try:
            fcntl.flock(
                lock.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )

        except BlockingIOError:
            print("Status: skipped")
            print(
                "Reason: another ingestion job is running"
            )
            return 2

        try:
            print(
                "=== THREATFORGE SCHEDULED INGESTION ===",
                flush=True,
            )

            print(
                f"Started UTC: {utc_now()}",
                flush=True,
            )

            print(
                "Mode: "
                + (
                    "EXECUTE"
                    if args.execute
                    else "DRY RUN"
                ),
                flush=True,
            )

            print(
                "Pipeline strategy: "
                + (
                    "INCREMENTAL BULK"
                    if getattr(
                        args,
                        "incremental_bulk",
                        False,
                    )
                    else "LEGACY BATCH"
                ),
                flush=True,
            )

            command = build_command(args)

            status, return_code = execute_pipeline(
                command
            )

            print(
                f"Status: {status}",
                flush=True,
            )

            print(
                f"Pipeline exit code: {return_code}",
                flush=True,
            )

            return 0 if status == "success" else 1

        finally:
            print(
                f"Finished UTC: {utc_now()}",
                flush=True,
            )

            fcntl.flock(
                lock.fileno(),
                fcntl.LOCK_UN,
            )


def main() -> int:
    args = parse_arguments()
    return run_job(args)


if __name__ == "__main__":
    raise SystemExit(main())
