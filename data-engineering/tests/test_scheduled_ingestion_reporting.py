
"""
ThreatForge M9.2 - Scheduled Ingestion Reporting Tests.

Verifies safe source-level operational summaries.

No network calls, database writes, or real subprocesses.
"""

import sys
from pathlib import Path

import pytest


PROCESSING_DIR = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "processing"
)

sys.path.insert(0, str(PROCESSING_DIR))

import run_scheduled_ingestion as runner  # noqa: E402


def make_summary(
    threatfox="success",
    urlhaus="success",
):
    """Build a simulated unified pipeline summary."""

    return (
        "=== PIPELINE SUMMARY ===\n"
        f"threatfox: {threatfox}\n"
        f"urlhaus: {urlhaus}\n"
    ).encode("utf-8")


def test_healthy_source_summary(capsys):
    runner.print_safe_pipeline_summary(
        make_summary(),
        return_code=0,
    )

    output = capsys.readouterr().out

    assert "ThreatFox: SUCCESS" in output
    assert "URLhaus: SUCCESS" in output
    assert "Sources succeeded: 2" in output
    assert "Sources failed: 0" in output
    assert "Overall status: HEALTHY" in output


def test_partial_source_failure(capsys):
    runner.print_safe_pipeline_summary(
        make_summary(
            threatfox="failed",
            urlhaus="success",
        ),
        return_code=2,
    )

    output = capsys.readouterr().out

    assert "ThreatFox: FAILED" in output
    assert "URLhaus: SUCCESS" in output
    assert "source_process_failure" in output
    assert "Sources failed: 1" in output
    assert "Overall status: DEGRADED" in output


def test_both_sources_failed(capsys):
    runner.print_safe_pipeline_summary(
        make_summary(
            threatfox="failed",
            urlhaus="timeout",
        ),
        return_code=2,
    )

    output = capsys.readouterr().out

    assert "ThreatFox: FAILED" in output
    assert "URLhaus: TIMEOUT" in output
    assert "source_process_failure" in output
    assert "source_timeout" in output
    assert "Overall status: FAILED" in output


def test_execution_error_category(capsys):
    runner.print_safe_pipeline_summary(
        make_summary(
            threatfox="execution_error",
            urlhaus="success",
        ),
        return_code=2,
    )

    output = capsys.readouterr().out

    assert "source_execution_error" in output
    assert "Overall status: DEGRADED" in output


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"unexpected output",
        b"=== PIPELINE SUMMARY ===\nthreatfox: success\n",
        (
            b"=== PIPELINE SUMMARY ===\n"
            b"threatfox: success\n"
            b"threatfox: failed\n"
            b"urlhaus: success\n"
        ),
    ],
)
def test_invalid_summary_is_rejected(
    capsys,
    payload,
):
    runner.print_safe_pipeline_summary(
        payload,
        return_code=0,
    )

    output = capsys.readouterr().out

    assert "Source summary: unavailable" in output
    assert "Overall status: HEALTHY" not in output


def test_inconsistent_exit_code_is_rejected(capsys):
    runner.print_safe_pipeline_summary(
        make_summary(),
        return_code=2,
    )

    output = capsys.readouterr().out

    assert "Source summary: unavailable" in output


def test_failure_with_zero_exit_code_is_rejected(capsys):
    runner.print_safe_pipeline_summary(
        make_summary(
            threatfox="failed",
        ),
        return_code=0,
    )

    output = capsys.readouterr().out

    assert "Source summary: unavailable" in output


def test_sensitive_child_output_is_not_forwarded(capsys):
    secret = "PRIVATE_TEST_CREDENTIAL"

    captured = (
        f"Authorization: {secret}\n"
        "Raw simulated provider response\n"
    ).encode("utf-8") + make_summary()

    runner.print_safe_pipeline_summary(
        captured,
        return_code=0,
    )

    output = capsys.readouterr().out

    assert secret not in output
    assert "Raw simulated provider response" not in output
    assert "ThreatFox: SUCCESS" in output
    assert "URLhaus: SUCCESS" in output


def test_oversized_summary_is_rejected(capsys):
    payload = b"X" * (
        runner.MAX_CAPTURE_BYTES + 1
    )

    runner.print_safe_pipeline_summary(
        payload,
        return_code=0,
    )

    output = capsys.readouterr().out

    assert "Source summary: unavailable" in output
    assert "Overall status: HEALTHY" not in output
