
"""
ThreatForge M9.3 - Incremental Bulk Integration Tests

Validates incremental record selection and its integration
with the existing bulk-ingestion lifecycle.

All external APIs and database interactions are mocked.

No live network calls or PostgreSQL writes occur.
"""

import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest


PROCESSING_DIR = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "processing"
)

sys.path.insert(0, str(PROCESSING_DIR))

import ingest_bulk_intelligence as bulk  # noqa: E402


def make_records(*ids):
    return [{"id": value} for value in ids]


def setup_threatfox(monkeypatch, records):
    monkeypatch.setattr(
        bulk,
        "load_threatfox",
        lambda: ("test-key", "https://example.invalid/api"),
    )

    monkeypatch.setattr(
        bulk,
        "fetch_recent_iocs",
        lambda **kwargs: {
            "query_status": "ok",
            "data": records,
        },
    )


def setup_urlhaus(monkeypatch, records):
    monkeypatch.setattr(
        bulk,
        "load_urlhaus",
        lambda: ("test-key", "https://example.invalid/api"),
    )

    monkeypatch.setattr(
        bulk,
        "fetch_recent_urls",
        lambda **kwargs: {
            "query_status": "ok",
            "urls": records,
        },
    )


def make_args(execute=False):
    return SimpleNamespace(
        source="threatfox",
        limit=5,
        days=1,
        incremental=True,
        execute=execute,
    )


def test_threatfox_incremental_prioritizes_unseen(
    monkeypatch,
):
    setup_threatfox(
        monkeypatch,
        make_records(1, 2, 3, 4, 5, 6, 7),
    )

    engine = MagicMock()

    lookup = Mock(return_value={
        "1": 20,
        "2": 10,
    })

    monkeypatch.setattr(
        bulk,
        "load_existing_run_ids",
        lookup,
    )

    counts = {}

    selected, available = bulk.collect_records(
        source="threatfox",
        limit=5,
        days=1,
        engine=engine,
        incremental=True,
        selection_counts=counts,
    )

    assert available == 7
    assert [item["id"] for item in selected] == [
        3, 4, 5, 6, 2
    ]

    assert counts == {
        "unseen": 4,
        "known": 1,
        "unidentified": 0,
    }

    lookup.assert_called_once()


def test_urlhaus_incremental_matches_normalized_ids(
    monkeypatch,
):
    setup_urlhaus(
        monkeypatch,
        make_records(" 1 ", "2", "3", "4", "5", "6"),
    )

    monkeypatch.setattr(
        bulk,
        "load_existing_run_ids",
        lambda **kwargs: {"1": 10},
    )

    counts = {}

    selected, available = bulk.collect_records(
        source="urlhaus",
        limit=5,
        days=1,
        engine=MagicMock(),
        incremental=True,
        selection_counts=counts,
    )

    assert available == 6

    assert [item["id"] for item in selected] == [
        "2", "3", "4", "5", " 1 "
    ]

    assert counts["unseen"] == 4
    assert counts["known"] == 1


def test_ordinary_bulk_selection_remains_unchanged(
    monkeypatch,
):
    setup_threatfox(
        monkeypatch,
        make_records(1, 2, 3, 4, 5),
    )

    lookup = Mock()

    monkeypatch.setattr(
        bulk,
        "load_existing_run_ids",
        lookup,
    )

    selected, available = bulk.collect_records(
        source="threatfox",
        limit=2,
        days=1,
    )

    assert available == 5
    assert [item["id"] for item in selected] == [1, 2]

    lookup.assert_not_called()


def test_incremental_selection_requires_database_engine(
    monkeypatch,
):
    setup_threatfox(
        monkeypatch,
        make_records(1, 2),
    )

    with pytest.raises(
        ValueError,
        match="requires a database engine",
    ):
        bulk.collect_records(
            source="threatfox",
            limit=5,
            days=1,
            incremental=True,
        )


def setup_main_environment(monkeypatch, execute=False):
    records = make_records(1, 2, 3, 4, 5, 6, 7)

    setup_threatfox(monkeypatch, records)

    monkeypatch.setattr(
        bulk,
        "parse_arguments",
        lambda: make_args(execute=execute),
    )

    engine = MagicMock()

    monkeypatch.setattr(
        bulk,
        "create_verified_engine",
        lambda: engine,
    )

    monkeypatch.setattr(
        bulk,
        "load_existing_run_ids",
        lambda **kwargs: {
            "1": 20,
            "2": 10,
        },
    )

    def fake_normalize(
        source,
        records,
        engine=None,
        source_id=None,
        run_id=None,
    ):
        return (
            [object() for _ in records],
            Counter({
                "normalized": len(records),
                "rejected": 0,
                "rejections_recorded": 0,
            }),
        )

    normalize = Mock(side_effect=fake_normalize)

    monkeypatch.setattr(
        bulk,
        "normalize_selected_records",
        normalize,
    )

    return engine, normalize


def test_incremental_dry_run_does_not_write(
    monkeypatch,
    capsys,
):
    engine, normalize = setup_main_environment(
        monkeypatch,
        execute=False,
    )

    start = Mock()
    persist = Mock()
    complete = Mock()

    monkeypatch.setattr(bulk, "start_ingestion_run", start)
    monkeypatch.setattr(bulk, "persist_batch", persist)
    monkeypatch.setattr(bulk, "complete_ingestion_run", complete)

    assert bulk.main() == 0

    start.assert_not_called()
    persist.assert_not_called()
    complete.assert_not_called()

    assert normalize.call_args.kwargs["engine"] is None
    assert normalize.call_args.kwargs["run_id"] is None

    engine.dispose.assert_called_once()

    output = capsys.readouterr().out

    assert "Unseen records selected: 4" in output
    assert "Known records selected for refresh: 1" in output
    assert "No PostgreSQL records were modified" in output


def test_incremental_execute_uses_existing_run_lifecycle(
    monkeypatch,
):
    engine, normalize = setup_main_environment(
        monkeypatch,
        execute=True,
    )

    start = Mock(
        return_value=SimpleNamespace(
            run_id=100,
            source_id=10,
        )
    )

    persist = Mock(
        return_value=Counter({
            "inserted": 4,
            "unchanged": 1,
        })
    )

    print_results = Mock(return_value=(5, 0))

    complete = Mock(
        return_value=SimpleNamespace(
            run_id=100,
            status="completed",
        )
    )

    monkeypatch.setattr(
        bulk,
        "start_ingestion_run",
        start,
    )

    monkeypatch.setattr(
        bulk,
        "persist_batch",
        persist,
    )

    monkeypatch.setattr(
        bulk,
        "print_persistence_results",
        print_results,
    )

    monkeypatch.setattr(
        bulk,
        "complete_ingestion_run",
        complete,
    )

    assert bulk.main() == 0

    start.assert_called_once_with(
        engine=engine,
        source_name="ThreatFox",
    )

    assert normalize.call_args.kwargs["run_id"] == 100

    assert normalize.call_args.kwargs["source_id"] == 10

    assert persist.call_args.kwargs[
        "ingestion_run_id"
    ] == 100

    complete.assert_called_once_with(
        engine=engine,
        run_id=100,
        records_received=5,
        records_normalized=5,
        records_rejected=0,
    )

    engine.dispose.assert_called_once()


def test_incremental_lookup_failure_is_safely_handled(
    monkeypatch,
    capsys,
):
    engine, normalize = setup_main_environment(
        monkeypatch,
        execute=False,
    )

    secret = "SENSITIVE_TEST_VALUE"

    def failing_lookup(**kwargs):
        raise RuntimeError(
            f"Simulated database failure: {secret}"
        )

    monkeypatch.setattr(
        bulk,
        "load_existing_run_ids",
        failing_lookup,
    )

    assert bulk.main() == 1

    normalize.assert_not_called()

    engine.dispose.assert_called_once()

    output = capsys.readouterr().out

    assert "Bulk ingestion failed: RuntimeError" in output
    assert secret not in output
