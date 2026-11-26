
"""
ThreatForge - Controlled Bulk Intelligence Ingestion

Supports ThreatFox and URLhaus intelligence ingestion.

Features:
- One intelligence source per invocation.
- Dry-run by default.
- Explicit --execute required for PostgreSQL writes.
- Maximum 1,000 selected records per invocation.
- Optional database-aware incremental selection.
- Unseen source records prioritized.
- Older known source records periodically refreshed.
- Reuses existing normalization and persistence.
- Preserves ingestion-run and observation history.
- No raw IOC values or credentials printed.

Incremental mode:
    --incremental

Incremental dry-run reads existing PostgreSQL state
but does not write ingestion records.

Automatic scheduled ingestion is not enabled here.
"""

import argparse
import sys
from pathlib import Path

import requests
from sqlalchemy.exc import SQLAlchemyError


SRC_DIR = Path(__file__).resolve().parents[1]

for directory in ("collectors", "models", "processing"):
    sys.path.insert(0, str(SRC_DIR / directory))


from threatfox_collector import (  # noqa: E402
    load_configuration as load_threatfox,
    fetch_recent_iocs,
)

from urlhaus_collector import (  # noqa: E402
    load_configuration as load_urlhaus,
    fetch_recent_urls,
)

from ingest_threatfox_batch import (  # noqa: E402
    create_verified_engine,
    normalize_batch as normalize_threatfox_batch,
    persist_batch,
    print_persistence_results,
    record_failed_run,
    classify_failure,
)

from ingest_urlhaus_batch import (  # noqa: E402
    normalize_batch as normalize_urlhaus_batch,
)

from ingestion_run_service import (  # noqa: E402
    IngestionFailureCategory,
    start_ingestion_run,
    complete_ingestion_run,
    fail_ingestion_run,
)

from incremental_selection import (  # noqa: E402
    get_source_record_id,
    load_existing_run_ids,
    select_incremental_records,
)


SOURCE_NAMES = {
    "threatfox": "ThreatFox",
    "urlhaus": "URLhaus",
}

MAX_BULK_SIZE = 1000


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Controlled ThreatForge bulk ingestion"
    )

    parser.add_argument(
        "--source",
        required=True,
        choices=tuple(SOURCE_NAMES),
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=500,
    )

    parser.add_argument(
        "--days",
        type=int,
        default=7,
        help="ThreatFox lookback period (1-7 days)",
    )

    parser.add_argument(
        "--incremental",
        action="store_true",
        help=(
            "Prioritize unseen records and refresh "
            "older known records using PostgreSQL state"
        ),
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help="Enable PostgreSQL writes",
    )

    args = parser.parse_args()

    if not 1 <= args.limit <= MAX_BULK_SIZE:
        parser.error("--limit must be between 1 and 1000")

    if not 1 <= args.days <= 7:
        parser.error("--days must be between 1 and 7")

    return args


def collect_records(
    source,
    limit,
    days,
    *,
    engine=None,
    incremental=False,
    selection_counts=None,
):
    """
    Fetch source records and select a bounded batch.

    Default mode preserves existing first-N selection.

    Incremental mode:
    - Requires an existing verified PostgreSQL engine.
    - Reads existing source-record identifiers.
    - Prioritizes unseen records.
    - Refreshes older known records.
    - Does not write or advance ingestion state.

    Returns:
        (selected_records, api_records_available)

    The return contract remains compatible with existing
    callers and bulk-ingestion tests.
    """

    if source == "threatfox":
        key, url = load_threatfox()

        response = fetch_recent_iocs(
            api_key=key,
            api_url=url,
            days=days,
        )

        field = "data"

    elif source == "urlhaus":
        key, url = load_urlhaus()

        response = fetch_recent_urls(
            api_key=key,
            api_url=url,
        )

        field = "urls"

    else:
        raise ValueError("Unsupported intelligence source")

    if not isinstance(response, dict):
        raise ValueError("Unexpected API response format")

    if response.get("query_status") != "ok":
        raise ValueError("Source API returned non-OK status")

    records = response.get(field)

    if not isinstance(records, list):
        raise ValueError("API response records must be a list")

    if incremental:
        if engine is None:
            raise ValueError(
                "Incremental selection requires a database engine"
            )

        existing_run_ids = load_existing_run_ids(
            engine=engine,
            source=source,
            records=records,
        )

        selected = select_incremental_records(
            source=source,
            records=records,
            limit=limit,
            existing_run_ids=existing_run_ids,
        )

        if selection_counts is not None:
            unseen_count = 0
            known_count = 0
            unidentified_count = 0

            for record in selected:
                record_id = get_source_record_id(
                    source,
                    record,
                )

                if record_id is None:
                    unidentified_count += 1

                elif record_id in existing_run_ids:
                    known_count += 1

                else:
                    unseen_count += 1

            selection_counts.update({
                "unseen": unseen_count,
                "known": known_count,
                "unidentified": unidentified_count,
            })

    else:
        selected = records[:limit]

    if any(not isinstance(item, dict) for item in selected):
        raise ValueError(
            "Selected records contain invalid objects"
        )

    return selected, len(records)


def normalize_selected_records(
    source,
    records,
    engine=None,
    source_id=None,
    run_id=None,
):
    """Normalize records using existing source-specific logic."""

    arguments = {
        "engine": engine,
        "source_id": source_id,
        "ingestion_run_id": run_id,
    }

    if source == "threatfox":
        return normalize_threatfox_batch(
            records,
            **arguments,
        )

    if source == "urlhaus":
        return normalize_urlhaus_batch(
            records,
            **arguments,
        )

    raise ValueError("Unsupported normalization source")


def main():
    args = parse_arguments()

    # getattr preserves compatibility with existing tests
    # that construct argument namespaces manually.
    incremental = getattr(
        args,
        "incremental",
        False,
    )

    source_name = SOURCE_NAMES[args.source]

    print("\n=== THREATFORGE BULK INGESTION ===")
    print(f"Source: {source_name}")
    print(f"Maximum selected records: {args.limit}")
    print(f"Mode: {'EXECUTE' if args.execute else 'DRY RUN'}")

    print(
        "Selection strategy: "
        + (
            "INCREMENTAL"
            if incremental
            else "FIRST_N"
        )
    )

    if args.source == "threatfox":
        print(f"ThreatFox lookback: {args.days} days")

    engine = None
    run_id = None
    source_id = None

    received = 0
    normalized = 0
    rejected = 0

    phase = "configuration"

    try:
        # Incremental dry-runs need read access to PostgreSQL.
        # Ordinary dry-runs retain their original behavior.
        if args.execute or incremental:
            engine = create_verified_engine()

        # Database ingestion runs are created only when
        # writes have been explicitly enabled.
        if args.execute:
            started = start_ingestion_run(
                engine=engine,
                source_name=source_name,
            )

            run_id = started.run_id
            source_id = started.source_id

            print("\n=== INGESTION RUN ===")
            print(f"Run ID: {run_id}")
            print("Database: threatforge_db")

        phase = "collection"

        selection_counts = {}

        records, available = collect_records(
            source=args.source,
            limit=args.limit,
            days=args.days,
            engine=engine,
            incremental=incremental,
            selection_counts=selection_counts,
        )

        received = len(records)

        print("\n=== COLLECTION ===")
        print(f"API records available: {available}")
        print(f"Selected for processing: {received}")

        if incremental:
            print("\n=== INCREMENTAL SELECTION ===")
            print(
                "Unseen records selected: "
                f"{selection_counts['unseen']}"
            )
            print(
                "Known records selected for refresh: "
                f"{selection_counts['known']}"
            )
            print(
                "Records requiring ID validation: "
                f"{selection_counts['unidentified']}"
            )

        phase = "normalization"

        # Dry-run normalization never receives the engine,
        # source ID, or run ID. It cannot write rejections.
        observations, counts = normalize_selected_records(
            source=args.source,
            records=records,
            engine=engine if args.execute else None,
            source_id=source_id if args.execute else None,
            run_id=run_id if args.execute else None,
        )

        normalized = counts["normalized"]
        rejected = counts["rejected"]

        if normalized + rejected != received:
            raise ValueError(
                "Normalization counts do not match input"
            )

        print("\n=== NORMALIZATION ===")
        print(f"Normalized: {normalized}")
        print(f"Rejected: {rejected}")
        print(
            "Rejections recorded: "
            f"{counts['rejections_recorded']}"
        )

        if not args.execute:
            print("\n=== BULK DRY RUN COMPLETE ===")
            print("No PostgreSQL records were modified.")
            return 0 if rejected == 0 else 2

        phase = "persistence"

        persistence_counts = persist_batch(
            engine=engine,
            observations=observations,
            ingestion_run_id=run_id,
        )

        successful, failures = print_persistence_results(
            persistence_counts
        )

        if successful + failures != normalized:
            raise RuntimeError(
                "Persistence outcomes do not match normalized count"
            )

        phase = "finalization"

        if failures:
            failed = fail_ingestion_run(
                engine=engine,
                run_id=run_id,
                failure_category=(
                    IngestionFailureCategory.PERSISTENCE_FAILURE
                ),
                records_received=received,
                records_normalized=normalized,
                records_rejected=rejected,
            )

            run_id = None

            print("\n=== BULK INGESTION FAILED ===")
            print(f"Run ID: {failed.run_id}")
            print("Reason: persistence failures")
            return 2

        completed = complete_ingestion_run(
            engine=engine,
            run_id=run_id,
            records_received=received,
            records_normalized=normalized,
            records_rejected=rejected,
        )

        run_id = None

        print("\n=== BULK INGESTION COMPLETE ===")
        print(f"Run ID: {completed.run_id}")
        print(f"Status: {completed.status}")
        print(f"Records received: {received}")
        print(f"Successfully persisted: {successful}")
        print(f"Normalization rejections: {rejected}")

        return 0 if rejected == 0 else 2

    except requests.RequestException as exc:
        print(
            "Bulk collection failed: "
            f"{type(exc).__name__}"
        )

        record_failed_run(
            engine,
            run_id,
            IngestionFailureCategory.API_FAILURE,
            received,
            normalized,
            rejected,
        )
        return 1

    except SQLAlchemyError as exc:
        print(
            "Bulk database operation failed: "
            f"{type(exc).__name__}"
        )

        record_failed_run(
            engine,
            run_id,
            IngestionFailureCategory.PERSISTENCE_FAILURE,
            received,
            normalized,
            rejected,
        )
        return 1

    except Exception as exc:
        print(
            "Bulk ingestion failed: "
            f"{type(exc).__name__}"
        )

        record_failed_run(
            engine,
            run_id,
            classify_failure(phase),
            received,
            normalized,
            rejected,
        )
        return 1

    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
