
"""
ThreatFox Collector Retry Tests.

Tests transient network failures, bounded retries,
HTTP status handling, and safe diagnostic output.

All HTTP requests and retry delays are mocked.
No live API calls or PostgreSQL writes occur.
"""

import sys
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests


COLLECTORS_DIR = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "collectors"
)

sys.path.insert(0, str(COLLECTORS_DIR))

import threatfox_collector as collector  # noqa: E402


API_URL = "https://threatfox-api.abuse.ch/api/v1/"
API_KEY = "test-key-not-real"


def make_response(
    status_code=200,
    payload=None,
):
    """Create a deterministic mocked HTTP response."""

    if payload is None:
        payload = {
            "query_status": "ok",
            "data": [],
        }

    response = Mock()
    response.status_code = status_code
    response.json.return_value = payload

    if status_code >= 400:
        response.raise_for_status.side_effect = (
            requests.exceptions.HTTPError(
                f"HTTP {status_code}"
            )
        )
    else:
        response.raise_for_status.return_value = None

    return response


@pytest.fixture
def retry_environment(monkeypatch):
    """Disable real retry delays and record attempts."""

    delays = []

    monkeypatch.setattr(
        collector.time,
        "sleep",
        lambda seconds: delays.append(seconds),
    )

    return delays


def test_successful_request_requires_one_attempt(
    monkeypatch,
    retry_environment,
):
    response = make_response()

    post = Mock(return_value=response)

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    result = collector.fetch_recent_iocs(
        API_KEY,
        API_URL,
        days=1,
    )

    assert result["query_status"] == "ok"
    assert post.call_count == 1
    assert retry_environment == []

    assert post.call_args.kwargs["timeout"] == 30
    assert post.call_args.kwargs["allow_redirects"] is False


@pytest.mark.parametrize(
    "transient_error",
    [
        requests.exceptions.ConnectionError(
            "simulated connection failure"
        ),
        requests.exceptions.Timeout(
            "simulated request timeout"
        ),
        requests.exceptions.ChunkedEncodingError(
            "simulated interrupted response"
        ),
    ],
)
def test_transient_failure_retries_and_recovers(
    monkeypatch,
    retry_environment,
    transient_error,
):
    post = Mock(
        side_effect=[
            transient_error,
            make_response(),
        ]
    )

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    result = collector.fetch_recent_iocs(
        API_KEY,
        API_URL,
    )

    assert result["query_status"] == "ok"
    assert post.call_count == 2
    assert retry_environment == [1]


@pytest.mark.parametrize(
    "status_code",
    [429, 500, 502, 503, 504],
)
def test_retryable_http_status_recovers(
    monkeypatch,
    retry_environment,
    status_code,
):
    failed_response = make_response(
        status_code=status_code
    )

    post = Mock(
        side_effect=[
            failed_response,
            make_response(),
        ]
    )

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    result = collector.fetch_recent_iocs(
        API_KEY,
        API_URL,
    )

    assert result["query_status"] == "ok"
    assert post.call_count == 2
    assert retry_environment == [1]
    failed_response.close.assert_called_once()


@pytest.mark.parametrize(
    "status_code",
    [400, 401, 403, 404],
)
def test_nonretryable_http_status_fails_immediately(
    monkeypatch,
    retry_environment,
    status_code,
):
    post = Mock(
        return_value=make_response(
            status_code=status_code
        )
    )

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    with pytest.raises(requests.exceptions.HTTPError):
        collector.fetch_recent_iocs(
            API_KEY,
            API_URL,
        )

    assert post.call_count == 1
    assert retry_environment == []


def test_retries_stop_after_three_attempts(
    monkeypatch,
    retry_environment,
):
    post = Mock(
        side_effect=requests.exceptions.ChunkedEncodingError(
            "simulated interrupted response"
        )
    )

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    with pytest.raises(
        requests.exceptions.ChunkedEncodingError
    ):
        collector.fetch_recent_iocs(
            API_KEY,
            API_URL,
        )

    assert post.call_count == 3
    assert retry_environment == [1, 2]


def test_retryable_http_failure_stops_after_three_attempts(
    monkeypatch,
    retry_environment,
):
    response = make_response(status_code=503)
    post = Mock(return_value=response)

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    with pytest.raises(requests.exceptions.HTTPError):
        collector.fetch_recent_iocs(
            API_KEY,
            API_URL,
        )

    assert post.call_count == 3
    assert retry_environment == [1, 2]


def test_invalid_json_is_not_retried(
    monkeypatch,
    retry_environment,
):
    response = make_response()
    response.json.side_effect = ValueError(
        "simulated JSON decoding failure"
    )

    post = Mock(return_value=response)

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    with pytest.raises(ValueError):
        collector.fetch_recent_iocs(
            API_KEY,
            API_URL,
        )

    assert post.call_count == 1
    assert retry_environment == []


def test_invalid_response_structure_is_not_retried(
    monkeypatch,
    retry_environment,
):
    post = Mock(
        return_value=make_response(
            payload=["unexpected", "list"]
        )
    )

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    with pytest.raises(
        ValueError,
        match="Unexpected ThreatFox response structure",
    ):
        collector.fetch_recent_iocs(
            API_KEY,
            API_URL,
        )

    assert post.call_count == 1
    assert retry_environment == []


def test_retry_logs_do_not_expose_credentials(
    monkeypatch,
    capsys,
    retry_environment,
):
    secret = "private-test-secret"

    post = Mock(
        side_effect=[
            requests.exceptions.ConnectionError(
                f"interrupted; token={secret}"
            ),
            make_response(),
        ]
    )

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    collector.fetch_recent_iocs(
        secret,
        API_URL,
    )

    output = capsys.readouterr()

    assert secret not in output.out
    assert secret not in output.err
    assert "ConnectionError" in output.out
    assert post.call_count == 2


def test_invalid_lookback_rejected_before_request(
    monkeypatch,
):
    post = Mock()

    monkeypatch.setattr(
        collector.requests,
        "post",
        post,
    )

    for invalid_days in (0, -1, True):
        with pytest.raises(ValueError):
            collector.fetch_recent_iocs(
                API_KEY,
                API_URL,
                days=invalid_days,
            )

    post.assert_not_called()
