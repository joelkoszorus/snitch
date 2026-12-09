"""Tests for alert summarization/deduplication."""
from snitch.summary import COLUMNS, summarize


def event(sig="ET TEST A", sid=1000, src="203.0.113.9", dst="10.0.0.5",
          severity=1, ts="2026-03-10T04:07:43.014112+0000"):
    return {
        "event_type": "alert",
        "alert_signature": sig,
        "alert_signature_id": sid,
        "alert_severity": severity,
        "src_ip": src,
        "dest_ip": dst,
        "timestamp": ts,
    }


def test_identical_events_collapse_to_one_row():
    rows = summarize([event() for _ in range(50)])
    assert len(rows) == 1
    assert rows[0]["Count"] == 50


def test_distinct_signatures_stay_separate():
    rows = summarize([event(sig="A", sid=1), event(sig="B", sid=2)])
    assert len(rows) == 2


def test_distinct_source_ips_stay_separate():
    rows = summarize([event(src="203.0.113.1"), event(src="203.0.113.2")])
    assert len(rows) == 2


def test_time_window_widens_across_events():
    rows = summarize([
        event(ts="2026-03-10T05:00:00.000000+0000"),
        event(ts="2026-03-10T03:00:00.000000+0000"),
        event(ts="2026-03-10T04:00:00.000000+0000"),
    ])
    assert rows[0]["First Seen"] == "2026-03-10T03:00:00.000000+0000"
    assert rows[0]["Last Seen"] == "2026-03-10T05:00:00.000000+0000"


def test_sorted_by_count_then_severity():
    rows = summarize(
        [event(sig="rare", sid=1, severity=1)]
        + [event(sig="common", sid=2, severity=3) for _ in range(5)]
    )
    assert rows[0]["Signature"] == "common"
    assert rows[0]["Count"] == 5


def test_equal_counts_break_ties_by_severity():
    rows = summarize([event(sig="low", sid=1, severity=3),
                      event(sig="high", sid=2, severity=1)])
    assert rows[0]["Signature"] == "high"


def test_rows_expose_every_declared_column():
    row = summarize([event()])[0]
    assert set(COLUMNS) <= set(row)


def test_empty_input():
    assert summarize([]) == []


def test_unparseable_timestamps_do_not_crash():
    rows = summarize([event(ts="garbage"), event(ts=None)])
    assert rows[0]["Count"] == 2


def test_non_scalar_fields_group_instead_of_crashing():
    """A malformed event can carry an object where an address belongs."""
    odd = event(src={"x": 1}, sig=["a", "b"])
    rows = summarize([odd, dict(odd)])
    assert len(rows) == 1
    assert rows[0]["Count"] == 2
