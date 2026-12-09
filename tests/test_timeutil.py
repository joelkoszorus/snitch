"""Tests for timestamp parsing and the --since cutoff."""
from datetime import datetime, timedelta, timezone

import pytest

from snitch.timeutil import parse_since, parse_timestamp

NOW = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)


# --- parse_timestamp ----------------------------------------------------------

@pytest.mark.parametrize("value", [
    "2026-03-10T04:07:43.014112+0000",   # native EVE
    "2026-03-10T04:07:43.014Z",          # Elasticsearch export
    "2026-03-10T04:07:43+00:00",         # ISO with colon offset
    "2026-03-10T04:07:43",               # no offset
    "2026-03-10",                        # date only
])
def test_supported_timestamp_shapes(value):
    """These must parse on Python 3.10, where fromisoformat handles none of the first two."""
    parsed = parse_timestamp(value)
    assert parsed is not None
    assert parsed.tzinfo is not None, "result must be timezone-aware for comparisons"


def test_native_and_es_timestamps_agree():
    a = parse_timestamp("2026-03-10T04:07:43.014112+0000")
    b = parse_timestamp("2026-03-10T04:07:43.014112+00:00")
    assert a == b


def test_offset_is_respected():
    utc = parse_timestamp("2026-03-10T04:00:00+0000")
    plus_two = parse_timestamp("2026-03-10T06:00:00+0200")
    assert utc == plus_two


def test_naive_timestamp_assumed_utc():
    assert parse_timestamp("2026-03-10T04:07:43").tzinfo == timezone.utc


@pytest.mark.parametrize("value", [None, "", "not a date", "2026-13-45T99:99:99", []])
def test_unparseable_returns_none(value):
    assert parse_timestamp(value) is None


# --- parse_since --------------------------------------------------------------

@pytest.mark.parametrize("text,delta", [
    ("30s", timedelta(seconds=30)),
    ("15m", timedelta(minutes=15)),
    ("24h", timedelta(hours=24)),
    ("7d",  timedelta(days=7)),
    ("2w",  timedelta(weeks=2)),
])
def test_duration_forms(text, delta):
    assert parse_since(text, now=NOW) == NOW - delta


def test_duration_is_case_insensitive():
    assert parse_since("24H", now=NOW) == parse_since("24h", now=NOW)


def test_absolute_timestamp_form():
    assert parse_since("2026-03-01", now=NOW) == parse_timestamp("2026-03-01")


@pytest.mark.parametrize("value", ["nonsense", "24x", "h24", "-5d", ""])
def test_invalid_since_raises(value):
    with pytest.raises(ValueError):
        parse_since(value, now=NOW)


def test_duration_past_the_start_of_time_is_a_value_error():
    with pytest.raises(ValueError, match="out of range"):
        parse_since("99999999d", now=NOW)
    with pytest.raises(ValueError, match="out of range"):
        parse_since("9999999999w", now=NOW)
