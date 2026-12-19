
"""
ThreatForge - Scheduled Incremental Ingestion Routing Tests

Validates command routing between the scheduled runner,
unified pipeline, and incremental bulk ingestion.

No live APIs, subprocesses, or database writes.
"""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


PROCESSING_DIR = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "processing"
)

sys.path.insert(0, str(PROCESSING_DIR))

import run_scheduled_ingestion as scheduler  # noqa: E402
import run_intelligence_pipeline as pipeline  # noqa: E402


def test_scheduler_defaults_to_safe_legacy_mode(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["scheduler"],
    )

    args = scheduler.parse_arguments()
    command = scheduler.build_command(args)

    assert args.incremental_bulk is False
    assert args.execute is False
    assert args.limit == 5

    assert "--incremental-bulk" not in command
    assert "--execute" not in command


def test_scheduler_routes_incremental_dry_run():
    args = SimpleNamespace(
        limit=20,
        days=1,
        incremental_bulk=True,
        execute=False,
    )

    command = scheduler.build_command(args)

    assert "--incremental-bulk" in command
    assert "--limit" in command
    assert command[command.index("--limit") + 1] == "20"
    assert "--execute" not in command


def test_scheduler_requires_explicit_execute_flag():
    args = SimpleNamespace(
        limit=20,
        days=1,
        incremental_bulk=True,
        execute=True,
    )

    command = scheduler.build_command(args)

    assert "--incremental-bulk" in command
    assert "--execute" in command


def test_scheduler_accepts_incremental_batch_size(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "scheduler",
            "--incremental-bulk",
            "--limit",
            "500",
        ],
    )

    args = scheduler.parse_arguments()

    assert args.incremental_bulk is True
    assert args.limit == 500
    assert args.execute is False


@pytest.mark.parametrize(
    "arguments",
    [
        ["--limit", "20"],
        ["--incremental-bulk", "--limit", "1001"],
        ["--incremental-bulk", "--days", "8"],
    ],
)
def test_scheduler_rejects_invalid_configuration(
    monkeypatch,
    arguments,
):
    monkeypatch.setattr(
        sys,
        "argv",
        ["scheduler", *arguments],
    )

    with pytest.raises(SystemExit) as error:
        scheduler.parse_arguments()

    assert error.value.code == 2


def test_pipeline_routes_threatfox_to_incremental_bulk():
    command = pipeline.build_command(
        source="threatfox",
        limit=20,
        days=1,
        execute=False,
        incremental_bulk=True,
    )

    assert command[0] == sys.executable
    assert command[1].endswith(
        "ingest_bulk_intelligence.py"
    )

    assert command[command.index("--source") + 1] == (
        "threatfox"
    )

    assert "--incremental" in command
    assert "--execute" not in command
    assert "--days" in command


def test_pipeline_routes_urlhaus_to_incremental_bulk():
    command = pipeline.build_command(
        source="urlhaus",
        limit=20,
        days=1,
        execute=False,
        incremental_bulk=True,
    )

    assert command[1].endswith(
        "ingest_bulk_intelligence.py"
    )

    assert command[command.index("--source") + 1] == (
        "urlhaus"
    )

    assert "--incremental" in command
    assert "--execute" not in command
    assert "--days" not in command


def test_pipeline_does_not_enable_writes_implicitly():
    command = pipeline.build_command(
        source="threatfox",
        limit=100,
        days=1,
        execute=False,
        incremental_bulk=True,
    )

    assert "--incremental" in command
    assert "--execute" not in command


def test_pipeline_execute_is_explicit():
    command = pipeline.build_command(
        source="urlhaus",
        limit=100,
        days=1,
        execute=True,
        incremental_bulk=True,
    )

    assert "--incremental" in command
    assert "--execute" in command


def test_unified_pipeline_invokes_both_incremental_sources(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pipeline",
            "--limit",
            "20",
            "--incremental-bulk",
        ],
    )

    calls = []

    def fake_run_source(**kwargs):
        calls.append(kwargs)

        return {
            "source": kwargs["source"],
            "status": "success",
            "return_code": 0,
        }

    monkeypatch.setattr(
        pipeline,
        "run_source",
        fake_run_source,
    )

    result = pipeline.main()

    assert result == 0
    assert len(calls) == 2

    assert [
        call["source"] for call in calls
    ] == ["threatfox", "urlhaus"]

    for call in calls:
        assert call["incremental_bulk"] is True
        assert call["execute"] is False
        assert call["limit"] == 20

    output = capsys.readouterr().out

    assert "Overall status: HEALTHY" in output
    assert "Sources succeeded: 2" in output
