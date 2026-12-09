"""The loader must degrade, not die, on hostile or damaged input.

A production eve.json is written by a live process and rotated underneath the
reader, so partial lines, encoding damage and syslog preambles are ordinary
rather than exceptional. Every fixture in tests/samples/malformed/ is a shape
that has to yield whatever is salvageable and warn about the rest.
"""
import sys
from pathlib import Path

import pytest

from snitch import loader
from snitch.cli import main
from snitch.loader import iter_events
from snitch.normalize import normalize

BAD_DIR = Path(__file__).parent / "samples" / "malformed"
BAD_SAMPLES = sorted(BAD_DIR.glob("*"))


def load(name):
    return [normalize(raw) for raw in iter_events(str(BAD_DIR / name))]


def signatures(name):
    return [n["alert_signature"] for n in load(name)]


# --- Nothing in here may raise ------------------------------------------------

def test_malformed_directory_is_populated():
    assert BAD_SAMPLES


@pytest.mark.parametrize("path", BAD_SAMPLES, ids=lambda p: p.name)
def test_never_raises(path):
    """Whatever the damage, iterating must complete."""
    for raw in iter_events(str(path)):
        normalize(raw)


# --- Individual failure modes -------------------------------------------------

def test_truncated_tail_keeps_the_complete_events(capsys):
    assert signatures("truncated_tail.ndjson") == [
        "ET SCAN Truncated Corpus One",
        "ET SCAN Truncated Corpus Two",
    ]
    assert "line 3" in capsys.readouterr().err


def test_bad_first_line_does_not_lose_the_rest_of_the_log(capsys):
    """A syslog preamble used to send the loader down the pretty-printed path."""
    assert signatures("bad_first_line.ndjson") == [
        "ET SCAN After Syslog Preamble One",
        "ET SCAN After Syslog Preamble Two",
    ]
    assert "line 1" in capsys.readouterr().err


def test_bad_first_line_streams_when_the_file_is_too_big_to_slurp(monkeypatch):
    """Above the blob ceiling the loader must keep streaming, not read it whole.

    Guards the regression directly: with the ceiling at zero, any fall back to
    a whole-file read would have to go through _read_blob.
    """
    monkeypatch.setattr(loader, "MAX_BLOB_BYTES", 0)

    def explode(path):
        raise AssertionError("streaming was abandoned for a whole-file read")

    monkeypatch.setattr(loader, "_read_blob", explode)
    assert len(signatures("bad_first_line.ndjson")) == 2


def test_invalid_utf8_is_replaced_not_fatal():
    """A rotated log with one corrupt byte still triages."""
    sigs = signatures("latin1_bytes.ndjson")
    assert len(sigs) == 4
    assert sigs[0] == "ET SCAN Before Bad Bytes"
    assert sigs[-1] == "ET SCAN After Bad Bytes"
    # The damaged characters survive as the Unicode replacement character.
    assert "�" in sigs[1]
    assert "�" in sigs[2]


def test_utf8_bom_does_not_hide_the_event():
    assert signatures("bom_prefixed.json") == ["ET SCAN BOM Prefixed"]


def test_bom_on_stdin_does_not_eat_the_first_event(monkeypatch, capsys):
    """PowerShell puts a BOM at the head of a pipe, and a file read's
    utf-8-sig never sees stdin."""
    import io

    from snitch.loader import iter_events as loader_iter

    piped = "\ufeff" + (BAD_DIR / "mixed_shapes.ndjson").read_text(encoding="utf-8")
    monkeypatch.setattr(sys, "stdin", io.StringIO(piped))
    events = [normalize(raw) for raw in loader_iter(None)]

    assert [n["alert_signature"] for n in events] == [
        "ET SCAN Native Line",
        "ET SCAN Wrapped In An ES Hit",
        "ET SCAN Native Again",
    ]
    assert capsys.readouterr().err == ""


def test_empty_file_yields_nothing_quietly(capsys):
    assert load("empty.ndjson") == []
    assert capsys.readouterr().err == ""


def test_alert_without_an_alert_block_still_normalizes():
    events = load("alert_missing_block.json")
    assert len(events) == 1
    assert events[0]["event_type"] == "alert"
    assert events[0]["alert_signature"] is None
    assert events[0]["src_ip"] == "185.220.101.47"


def test_alert_without_an_alert_block_extracts_without_blank_iocs():
    from snitch.extractors.alert import extract

    result = extract(load("alert_missing_block.json")[0])
    assert result["key_details"]["Alert Signature"] is None
    assert all(v is not None for v in result["iocs"].values())


def test_mixed_shapes_in_one_file_all_load():
    """Native EVE and Elasticsearch hits interleaved line by line."""
    events = load("mixed_shapes.ndjson")
    assert [n["alert_signature"] for n in events] == [
        "ET SCAN Native Line",
        "ET SCAN Wrapped In An ES Hit",
        "ET SCAN Native Again",
    ]
    # The ES hit's Logstash enrichment must survive alongside the native lines.
    assert events[1]["geoip_src_country"] == "Netherlands"


# --- End to end ---------------------------------------------------------------

@pytest.mark.parametrize("path", BAD_SAMPLES, ids=lambda p: p.name)
def test_cli_exits_cleanly_on_every_malformed_file(monkeypatch, capsys, path):
    """Exit 0 with results or 1 with none - never a traceback."""
    monkeypatch.setattr(sys, "argv", ["snitch", str(path), "--no-color"])
    code = 0
    try:
        main()
    except SystemExit as exc:
        code = exc.code
    assert code in (0, 1)


# --- Hostile structure --------------------------------------------------------

def test_nesting_too_deep_to_parse_is_a_warning(tmp_path, capsys):
    path = tmp_path / "deep.ndjson"
    path.write_text("[" * 200_000 + "\n" + '{"event_type": "alert"}\n', encoding="utf-8")
    events = list(iter_events(str(path)))
    assert events == [{"event_type": "alert"}]
    assert "line 1" in capsys.readouterr().err


def test_deeply_nested_arrays_do_not_exhaust_the_stack():
    """The parser may accept nesting deeper than Python's recursion limit."""
    nested = {"event_type": "alert"}
    for _ in range(sys.getrecursionlimit() * 5):
        nested = [nested]
    assert list(loader._iter_parsed(nested)) == [{"event_type": "alert"}]


def test_es_hit_whose_fields_is_not_an_object(tmp_path):
    path = tmp_path / "es.ndjson"
    path.write_text('{"_index": "x", "fields": "oops"}\n', encoding="utf-8")
    events = list(iter_events(str(path)))
    assert events == [{"_index": "x", "fields": "oops"}]
