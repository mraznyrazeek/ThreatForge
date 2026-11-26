
"""
ThreatForge M9.3 - Incremental Selection Tests

Tests source identity matching, unseen-record priority,
known-record refresh fairness, batch limits, and
read-only database lookup.

All database interactions are mocked.
No network calls or PostgreSQL writes occur.
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest


PROCESSING_DIR = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "processing"
)

sys.path.insert(0, str(PROCESSING_DIR))

import incremental_selection as selector  # noqa: E402


def records_with_ids(*ids):
    return [{"id": value} for value in ids]


def selected_ids(records):
    return [record["id"] for record in records]


def test_threatfox_identifier_matching():
    assert selector.get_source_record_id(
        "threatfox",
        {"id": 123},
    ) == "123"

    assert selector.get_source_record_id(
        "threatfox",
        {"id": " 123 "},
    ) == " 123 "


def test_urlhaus_identifier_matching():
    assert selector.get_source_record_id(
        "urlhaus",
        {"id": " 456 "},
    ) == "456"


@pytest.mark.parametrize(
    "value",
    [None, True, [], {}],
)
def test_invalid_identifiers_are_not_looked_up(value):
    assert selector.get_source_record_id(
        "urlhaus",
        {"id": value},
    ) is None


def test_unseen_records_are_prioritized():
    records = records_with_ids(1, 2, 3, 4, 5)

    result = selector.select_incremental_records(
        "threatfox",
        records,
        limit=3,
        existing_run_ids={
            "1": 10,
            "2": 11,
        },
    )

    assert selected_ids(result) == [3, 4, 5]


def test_known_records_refresh_oldest_first():
    records = records_with_ids(1, 2, 3, 4)

    result = selector.select_incremental_records(
        "threatfox",
        records,
        limit=3,
        existing_run_ids={
            "1": 40,
            "2": 10,
            "3": 30,
            "4": 20,
        },
    )

    assert selected_ids(result) == [2, 4, 3]


def test_refresh_capacity_reserved_for_known_records():
    records = records_with_ids(
        1, 2, 3, 4, 5, 6, 7
    )

    result = selector.select_incremental_records(
        "threatfox",
        records,
        limit=5,
        existing_run_ids={
            "1": 20,
            "2": 10,
        },
    )

    assert selected_ids(result) == [3, 4, 5, 6, 2]


def test_unused_refresh_capacity_goes_to_new_records():
    records = records_with_ids(1, 2, 3, 4, 5)

    result = selector.select_incremental_records(
        "threatfox",
        records,
        limit=5,
        existing_run_ids={},
    )

    assert selected_ids(result) == [1, 2, 3, 4, 5]


def test_known_records_fill_remaining_capacity():
    records = records_with_ids(1, 2, 3, 4, 5)

    result = selector.select_incremental_records(
        "threatfox",
        records,
        limit=5,
        existing_run_ids={
            "1": 50,
            "2": 40,
            "3": 30,
            "4": 20,
            "5": 10,
        },
    )

    assert selected_ids(result) == [5, 4, 3, 2, 1]


def test_duplicate_source_records_selected_once():
    records = records_with_ids(1, 1, 2, 2, 3)

    result = selector.select_incremental_records(
        "threatfox",
        records,
        limit=5,
        existing_run_ids={},
    )

    assert selected_ids(result) == [1, 2, 3]


def test_null_run_id_still_means_known_record():
    records = records_with_ids(1, 2, 3, 4, 5, 6)

    result = selector.select_incremental_records(
        "threatfox",
        records,
        limit=5,
        existing_run_ids={
            "1": None,
            "2": 100,
        },
    )

    assert selected_ids(result) == [3, 4, 5, 6, 1]


def test_invalid_batch_limits_rejected():
    for limit in (0, -1, 1001, True):
        with pytest.raises(ValueError):
            selector.select_incremental_records(
                "threatfox",
                [],
                limit,
                {},
            )


def test_unknown_source_rejected():
    with pytest.raises(ValueError):
        selector.select_incremental_records(
            "unknown",
            [],
            5,
            {},
        )


def test_database_lookup_is_read_only_and_batched():
    engine = MagicMock()
    connection = (
        engine.connect.return_value
        .__enter__.return_value
    )

    result = MagicMock()
    result.mappings.return_value.all.return_value = [
        {
            "source_record_id": "1",
            "latest_ingestion_run_id": 42,
        },
    ]

    connection.execute.side_effect = [
        MagicMock(),
        result,
    ]

    existing = selector.load_existing_run_ids(
        engine,
        "threatfox",
        records_with_ids(1, 2, 2),
    )

    assert existing == {"1": 42}

    assert connection.execute.call_count == 2

    first_sql = (
        connection.execute.call_args_list[0]
        .args[0]
        .text
    )

    assert "SET TRANSACTION READ ONLY" in first_sql

    params = (
        connection.execute.call_args_list[1]
        .args[1]
    )

    assert params["source_name"] == "ThreatFox"
    assert params["record_ids"] == ["1", "2"]


def test_empty_candidate_list_skips_database():
    engine = MagicMock()

    result = selector.load_existing_run_ids(
        engine,
        "urlhaus",
        [],
    )

    assert result == {}
    engine.connect.assert_not_called()
