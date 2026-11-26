
"""
ThreatForge M9.3 - Incremental Intelligence Selection

Selects bounded batches of source records using existing
PostgreSQL observation state.

Selection priorities:
1. Previously unseen source records.
2. Least recently ingested known source records.
3. Malformed or unidentified records, when space remains.

When both unseen and known records are available, reserve
approximately 20 percent of the batch for known-record
refreshes.

Safety:
- Database access is read-only.
- No checkpoints or database writes.
- No IOC values or API payloads are logged.
- Selection does not advance ingestion state.
"""

from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Engine


SOURCE_NAMES = {
    "threatfox": "ThreatFox",
    "urlhaus": "URLhaus",
}

MAX_BATCH_SIZE = 1000

EXISTING_RECORDS_SQL = text(
    """
    SELECT
        o.source_record_id,
        o.latest_ingestion_run_id
    FROM indicator_observations AS o
    JOIN intelligence_sources AS s
        ON s.id = o.source_id
    WHERE s.name = :source_name
      AND o.source_record_id = ANY(
          CAST(:record_ids AS TEXT[])
      )
    """
)


def validate_source(source: str) -> None:
    """Allow only explicitly supported intelligence sources."""

    if source not in SOURCE_NAMES:
        raise ValueError("Unsupported intelligence source")


def get_source_record_id(
    source: str,
    record: Any,
) -> str | None:
    """
    Match the existing source normalizers' ID conventions.

    ThreatFox: str(record["id"])
    URLhaus: str(record["id"]).strip()

    Invalid or missing IDs remain available for the
    existing normalization rejection process.
    """

    validate_source(source)

    if not isinstance(record, dict):
        return None

    value = record.get("id")

    if (
        isinstance(value, bool)
        or not isinstance(value, (str, int))
    ):
        return None

    source_id = str(value)

    if source == "urlhaus":
        source_id = source_id.strip()

    return source_id or None


def load_existing_run_ids(
    engine: Engine,
    source: str,
    records: list[dict],
) -> dict[str, int | None]:
    """
    Read existing observation IDs and processing recency.

    Queries only the identifiers present in the current
    API response, using one PostgreSQL lookup.

    A null latest_ingestion_run_id indicates an existing
    observation without a linked ingestion run.
    """

    validate_source(source)

    candidate_ids = list(
        dict.fromkeys(
            record_id
            for record in records
            if (
                record_id := get_source_record_id(
                    source,
                    record,
                )
            ) is not None
        )
    )

    if not candidate_ids:
        return {}

    with engine.connect() as connection:
        connection.execute(
            text("SET TRANSACTION READ ONLY")
        )

        rows = connection.execute(
            EXISTING_RECORDS_SQL,
            {
                "source_name": SOURCE_NAMES[source],
                "record_ids": candidate_ids,
            },
        ).mappings().all()

    return {
        row["source_record_id"]: (
            row["latest_ingestion_run_id"]
        )
        for row in rows
    }


def select_incremental_records(
    source: str,
    records: list[dict],
    limit: int,
    existing_run_ids: dict[str, int | None],
) -> list[dict]:
    """
    Select a bounded, source-aware incremental batch.

    New records retain their API order.

    Known records are ordered by latest ingestion run ID,
    oldest first. This makes unchanged known records
    rotate through future ingestion runs.

    An observed ID is considered known even when its
    latest_ingestion_run_id is NULL.

    Duplicate valid source IDs within one API response
    are selected only once.
    """

    validate_source(source)

    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or not 1 <= limit <= MAX_BATCH_SIZE
    ):
        raise ValueError("Invalid incremental batch limit")

    unseen = []
    known = []
    unidentified = []

    encountered_ids = set()

    for index, record in enumerate(records):
        record_id = get_source_record_id(
            source,
            record,
        )

        if record_id is None:
            unidentified.append(record)
            continue

        if record_id in encountered_ids:
            continue

        encountered_ids.add(record_id)

        if record_id in existing_run_ids:
            last_run_id = existing_run_ids[record_id]

            known.append((
                0 if last_run_id is None else last_run_id,
                index,
                record,
            ))
        else:
            unseen.append(record)

    # Oldest processed records are refreshed first.
    # API order breaks ties deterministically.
    known.sort(
        key=lambda item: (item[0], item[1])
    )

    known_records = [
        item[2] for item in known
    ]

    # Reserve up to 20% for known-record refreshes.
    # Small batches under five prioritize unseen records.
    refresh_reservation = min(
        len(known_records),
        limit // 5,
    )

    new_quota = limit - refresh_reservation

    selected = (
        unseen[:new_quota]
        + known_records[:refresh_reservation]
    )

    # Fill any unused capacity, preferring unseen records,
    # then known records, then unidentified records.
    remaining_pools = (
        unseen[new_quota:],
        known_records[refresh_reservation:],
        unidentified,
    )

    for pool in remaining_pools:
        remaining = limit - len(selected)

        if remaining <= 0:
            break

        selected.extend(pool[:remaining])

    return selected
