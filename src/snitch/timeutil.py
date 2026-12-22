"""Timestamp parsing for EVE events and the --since filter."""
import re
from datetime import datetime, timedelta, timezone

# Suricata EVE emits "2026-03-10T04:07:43.014112+0000"; Elasticsearch exports
# emit "2026-03-10T04:07:43.014Z". datetime.fromisoformat could not parse a "Z"
# suffix or a colon-less offset until Python 3.11, and this package supports
# 3.10 — so explicit strptime patterns are tried first and fromisoformat is the
# fallback, not the other way round.
_TIMESTAMP_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d",
)

_DURATION_RE = re.compile(r"^(\d+)\s*([smhdw])$", re.IGNORECASE)
_DURATION_UNITS = {
    "s": "seconds",
    "m": "minutes",
    "h": "hours",
    "d": "days",
    "w": "weeks",
}


def _as_aware(dt: datetime) -> datetime:
    """Assume UTC for naive timestamps so comparisons never raise."""
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def parse_timestamp(value) -> datetime | None:
    """Parse an EVE or Elasticsearch timestamp into an aware datetime.

    Returns None rather than raising when *value* is missing or unrecognised —
    events with unusable timestamps should be skipped by a filter, not crash it.
    """
    if not value:
        return None
    text = str(value).strip()
    for fmt in _TIMESTAMP_FORMATS:
        try:
            return _as_aware(datetime.strptime(text, fmt))
        except ValueError:
            continue
    try:
        return _as_aware(datetime.fromisoformat(text))
    except ValueError:
        return None


def chronological(events: list[dict]) -> list[dict]:
    """*events* oldest first. Ties keep their order; undated events go last."""
    undated = datetime.max.replace(tzinfo=timezone.utc)
    return sorted(events, key=lambda e: parse_timestamp(e.get("timestamp")) or undated)


def parse_since(value, now: datetime | None = None) -> datetime:
    """Resolve a --since argument into an absolute cutoff.

    Accepts a relative duration ("30m", "24h", "7d", "2w") or any absolute
    timestamp ``parse_timestamp`` understands. Raises ValueError otherwise so
    the CLI can report a usage error instead of silently filtering everything.
    """
    text = str(value).strip()
    match = _DURATION_RE.match(text)
    if match:
        amount, unit = match.groups()
        reference = now or datetime.now(timezone.utc)
        try:
            return reference - timedelta(**{_DURATION_UNITS[unit.lower()]: int(amount)})
        except OverflowError:
            # Further back than a datetime can go (year 1); a usage error, not a crash.
            raise ValueError(f"--since value out of range: {value!r}") from None

    parsed = parse_timestamp(text)
    if parsed is None:
        raise ValueError(
            f"unrecognised --since value: {value!r} "
            "(expected a duration like 24h/7d or a timestamp like 2026-03-10)"
        )
    return parsed
