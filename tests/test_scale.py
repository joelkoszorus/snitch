"""Prove the constant-memory claim the README makes, rather than asserting it.

tests/samples/large/bulk_5k.ndjson.gz is 5,000 alerts of the shape a busy
sensor produces: a few rules repeating endlessly. It ships gzipped because the
uncompressed form is megabytes of near-identical text; the tests expand it into
tmp_path and read it from there, which is also how a real eve.json is read.
"""
import gc
import gzip
import json
import shutil
import sys
import tracemalloc
from pathlib import Path

import pytest

from snitch.cli import main
from snitch.loader import iter_events
from snitch.normalize import normalize
from snitch.summary import summarize

ARCHIVE = Path(__file__).parent / "samples" / "large" / "bulk_5k.ndjson.gz"
EXPECTED_EVENTS = 5000


@pytest.fixture(scope="module")
def bulk_log(tmp_path_factory):
    """The expanded NDJSON log, written once for the whole module."""
    target = tmp_path_factory.mktemp("large") / "bulk_5k.ndjson"
    with gzip.open(ARCHIVE, "rb") as src, target.open("wb") as dst:
        shutil.copyfileobj(src, dst)
    return target


def _peak_bytes(path, limit=None):
    """Peak traced allocation while streaming *limit* events from *path*."""
    gc.collect()
    tracemalloc.start()
    try:
        count = 0
        for raw in iter_events(str(path)):
            normalize(raw)
            count += 1
            if limit is not None and count >= limit:
                break
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return peak, count


@pytest.fixture(scope="module")
def full_peak(bulk_log):
    """Peak for a full pass, measured once - tracemalloc is expensive."""
    peak, count = _peak_bytes(bulk_log)
    assert count == EXPECTED_EVENTS
    return peak


# --- The fixture is what it claims to be --------------------------------------

def test_archive_is_committed():
    assert ARCHIVE.is_file(), "the scale fixture is missing"


def test_expands_to_the_expected_event_count(bulk_log):
    assert sum(1 for _ in iter_events(str(bulk_log))) == EXPECTED_EVENTS


def test_expanded_log_is_substantially_larger_than_the_archive(bulk_log):
    """If it compressed to nothing the test would be measuring nothing."""
    assert bulk_log.stat().st_size > 1_000_000


# --- Constant memory ----------------------------------------------------------

def test_streaming_memory_does_not_scale_with_event_count(bulk_log, full_peak):
    """Ten times the events must not mean ten times the memory."""
    small_peak, small_count = _peak_bytes(bulk_log, limit=EXPECTED_EVENTS // 10)

    assert small_count == EXPECTED_EVENTS // 10
    # Generous headroom: the point is "flat", not "identical". Linear growth
    # would put this at ~10x.
    assert full_peak < small_peak * 3, (
        f"peak grew from {small_peak} to {full_peak} bytes across a 10x event count"
    )


def test_streaming_peak_stays_below_the_file_size(bulk_log, full_peak):
    """Constant memory means never holding the log, so peak < file size."""
    assert full_peak < bulk_log.stat().st_size / 2


def test_json_array_of_the_same_events_is_buffered(bulk_log, full_peak, tmp_path):
    """The documented exception: an array cannot be parsed incrementally.

    Asserting the contrast keeps the README's memory table honest - if arrays
    ever started streaming, this is the test that would say so.
    """
    events = [json.loads(line) for line in bulk_log.read_text(encoding="utf-8").splitlines()]
    array_file = tmp_path / "bulk_5k.json"
    array_file.write_text(json.dumps(events), encoding="utf-8")

    array_peak, array_count = _peak_bytes(array_file)

    assert array_count == EXPECTED_EVENTS
    assert array_peak > full_peak * 10


# --- Summarising stays bounded too --------------------------------------------

def test_summary_is_bounded_by_group_count_not_event_count(bulk_log):
    rows = summarize(normalize(raw) for raw in iter_events(str(bulk_log)))
    assert sum(r["Count"] for r in rows) == EXPECTED_EVENTS
    # Six rules across five sources and three targets: a small, fixed ceiling.
    assert len(rows) <= 90


def test_cli_summarises_the_whole_log(monkeypatch, capsys, bulk_log):
    monkeypatch.setattr(sys, "argv", ["snitch", str(bulk_log), "--summary", "--no-color"])
    code = 0
    try:
        main()
    except SystemExit as exc:
        code = exc.code
    out = capsys.readouterr().out
    assert code == 0
    assert "ET EXPLOIT Apache HTTP Server" in out


def test_cli_limit_stops_early(monkeypatch, capsys, bulk_log):
    """--limit must short-circuit the generator, not filter after the fact."""
    monkeypatch.setattr(
        sys, "argv",
        ["snitch", str(bulk_log), "--limit", "3", "--format", "json", "--no-color"],
    )
    try:
        main()
    except SystemExit:
        pass
    assert len(json.loads(capsys.readouterr().out)) == 3
