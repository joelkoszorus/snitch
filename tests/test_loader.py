"""Tests for EVE JSON loading across the supported input shapes."""
import gzip
import io
import json
import sys

from snitch import loader
from snitch.loader import iter_events

NATIVE = {
    "event_type": "alert",
    "timestamp": "2026-03-10T04:07:43.014112+0000",
    "src_ip": "203.0.113.9",
    "dest_ip": "10.0.0.5",
    "alert": {"signature": "ET TEST One", "severity": 1},
}


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


# --- Native NDJSON ------------------------------------------------------------

def test_ndjson_streams_every_line(tmp_path):
    body = "\n".join(json.dumps(NATIVE) for _ in range(3))
    events = list(iter_events(_write(tmp_path, "eve.json", body)))
    assert len(events) == 3
    assert events[0]["alert"]["signature"] == "ET TEST One"


def test_blank_lines_are_skipped(tmp_path):
    body = f"{json.dumps(NATIVE)}\n\n\n{json.dumps(NATIVE)}\n"
    assert len(list(iter_events(_write(tmp_path, "eve.json", body)))) == 2


def test_large_ndjson_file_is_not_read_whole(tmp_path, monkeypatch):
    """The streaming path must not call read_text() on an NDJSON file.

    This is the regression guard for the loader's memory ceiling: a production
    eve.json is far too large to pull into memory just to iterate it.
    """
    from pathlib import Path

    body = "\n".join(json.dumps(NATIVE) for _ in range(500))
    path = _write(tmp_path, "eve.json", body)

    def explode(*args, **kwargs):
        raise AssertionError("read_text() called on an NDJSON file — streaming was bypassed")

    monkeypatch.setattr(Path, "read_text", explode)
    assert len(list(iter_events(path))) == 500


# --- JSON array ---------------------------------------------------------------

def test_json_array_of_native_events(tmp_path):
    body = json.dumps([NATIVE, NATIVE])
    assert len(list(iter_events(_write(tmp_path, "arr.json", body)))) == 2


def test_pretty_printed_single_object(tmp_path):
    """A multi-line object parses as one event without per-line warnings."""
    path = _write(tmp_path, "pretty.json", json.dumps(NATIVE, indent=2))
    events = list(iter_events(path))
    assert len(events) == 1
    assert events[0]["alert"]["signature"] == "ET TEST One"


def test_pretty_printed_object_emits_no_warnings(tmp_path, capsys):
    path = _write(tmp_path, "pretty.json", json.dumps(NATIVE, indent=2))
    list(iter_events(path))
    assert "Warning" not in capsys.readouterr().err


# --- Elasticsearch hits -------------------------------------------------------

def test_es_hit_unwraps_message(tmp_path):
    hit = {
        "_index": "suricata-2026.03.10",
        "fields": {
            "message": [json.dumps(NATIVE)],
            "geoip.src.country_name": ["United States"],
        },
    }
    events = list(iter_events(_write(tmp_path, "es.json", json.dumps([hit]))))
    assert len(events) == 1
    assert events[0]["alert"]["signature"] == "ET TEST One"
    # Flattened ES fields are attached so normalize can recover enrichment.
    assert events[0]["_es_fields"]["geoip.src.country_name"] == "United States"
    assert "message" not in events[0]["_es_fields"]


def test_es_hit_without_message_rebuilds_top_level_fields(tmp_path):
    hit = {"_index": "x", "fields": {"event_type": ["alert"], "src_ip": ["203.0.113.9"]}}
    event = list(iter_events(_write(tmp_path, "es.json", json.dumps([hit]))))[0]
    assert event["event_type"] == "alert"
    assert event["src_ip"] == "203.0.113.9"
    assert event["_es_fields"]["src_ip"] == "203.0.113.9"


def test_es_hit_without_message_rebuilds_nested_fields(tmp_path):
    """ES stores "alert.signature" flat; the pipeline navigates nested dicts.

    Without reassembly, an export whose message is missing loses everything
    below the top level — signature, severity, and all rule metadata.
    """
    hit = {"_index": "x", "fields": {
        "event_type": ["alert"],
        "alert.signature": ["ET TEST Nested"],
        "alert.severity": [1],
        "alert.signature_id": [2034125],
        "alert.metadata.cve": ["CVE_2021_41773"],
        "flow.bytes_toserver": [1200],
    }}
    event = list(iter_events(_write(tmp_path, "es.json", json.dumps([hit]))))[0]
    assert event["alert"]["signature"] == "ET TEST Nested"
    assert event["alert"]["severity"] == 1
    assert event["alert"]["signature_id"] == 2034125
    assert event["alert"]["metadata"]["cve"] == "CVE_2021_41773"
    assert event["flow"]["bytes_toserver"] == 1200


def test_es_multi_valued_field_is_not_truncated(tmp_path):
    """A multi-element list is genuinely multi-valued and must survive whole.

    Collapsing it to its first element would silently drop the CISA_KEV tag.
    """
    hit = {"_index": "x", "fields": {
        "event_type": ["alert"],
        "alert.metadata.tag": ["Description_Generated_By_Proofpoint_Nexus", "CISA_KEV"],
    }}
    event = list(iter_events(_write(tmp_path, "es.json", json.dumps([hit]))))[0]
    assert event["alert"]["metadata"]["tag"] == [
        "Description_Generated_By_Proofpoint_Nexus", "CISA_KEV",
    ]


def test_es_scalar_key_wins_over_deeper_subkey(tmp_path):
    """Kibana exports carry both "alert.signature" and "alert.signature.keyword"."""
    hit = {"_index": "x", "fields": {
        "event_type": ["alert"],
        "alert.signature": ["ET TEST Collision"],
        "alert.signature.keyword": ["ET TEST Collision"],
    }}
    event = list(iter_events(_write(tmp_path, "es.json", json.dumps([hit]))))[0]
    assert event["alert"]["signature"] == "ET TEST Collision"


def test_es_hit_with_unparseable_message_falls_back(tmp_path):
    hit = {"_index": "x", "fields": {
        "message": ["{not json"],
        "event_type": ["alert"],
        "alert.signature": ["ET TEST Recovered"],
    }}
    event = list(iter_events(_write(tmp_path, "es.json", json.dumps([hit]))))[0]
    assert event["event_type"] == "alert"
    assert event["alert"]["signature"] == "ET TEST Recovered"
    # The unusable message string must not leak into the rebuilt event.
    assert "message" not in event


# --- Failure and edge cases ---------------------------------------------------

def test_malformed_line_warns_and_continues(tmp_path, capsys):
    body = f"{json.dumps(NATIVE)}\n{{not json\n{json.dumps(NATIVE)}\n"
    events = list(iter_events(_write(tmp_path, "eve.json", body)))
    assert len(events) == 2
    err = capsys.readouterr().err
    assert "Warning" in err and "line 2" in err


def test_empty_file_yields_nothing(tmp_path):
    assert list(iter_events(_write(tmp_path, "empty.json", ""))) == []


def test_whitespace_only_file_yields_nothing(tmp_path):
    assert list(iter_events(_write(tmp_path, "ws.json", "   \n\n  \n"))) == []


def test_non_dict_entries_are_ignored(tmp_path):
    body = json.dumps([NATIVE, "a string", 42, None])
    assert len(list(iter_events(_write(tmp_path, "mixed.json", body)))) == 1


def test_stdin_reads_whole_blob(monkeypatch):
    """stdin must stay a single read so large terminal pastes are not truncated."""
    import io

    stream = io.StringIO(json.dumps([NATIVE, NATIVE]))
    stream.isatty = lambda: False
    monkeypatch.setattr("sys.stdin", stream)
    assert len(list(iter_events(None))) == 2


# --- gzip ---------------------------------------------------------------------

def _write_gz(tmp_path, name, text):
    path = tmp_path / name
    path.write_bytes(gzip.compress(text.encode("utf-8")))
    return str(path)


def test_gzipped_ndjson_streams_every_line(tmp_path):
    body = "\n".join(json.dumps(NATIVE) for _ in range(3))
    events = list(iter_events(_write_gz(tmp_path, "eve.json.1.gz", body)))
    assert len(events) == 3
    assert events[0]["alert"]["signature"] == "ET TEST One"


def test_gzip_is_detected_by_content_not_name(tmp_path):
    """A rotated log renamed to .json is still compressed."""
    body = "\n".join(json.dumps(NATIVE) for _ in range(2))
    assert len(list(iter_events(_write_gz(tmp_path, "eve.json", body)))) == 2


def test_gzipped_json_array_and_pretty_object(tmp_path, capsys):
    assert len(list(iter_events(_write_gz(tmp_path, "a.gz", json.dumps([NATIVE, NATIVE]))))) == 2
    assert len(list(iter_events(_write_gz(tmp_path, "p.gz", json.dumps(NATIVE, indent=2))))) == 1
    assert "Warning" not in capsys.readouterr().err


def test_truncated_gzip_keeps_every_complete_event(tmp_path, capsys):
    """An interrupted compression still holds everything before the cut."""
    body = "\n".join(json.dumps({**NATIVE, "flow_id": i}) for i in range(2000)) + "\n"
    whole = gzip.compress(body.encode("utf-8"))
    path = tmp_path / "cut.gz"
    path.write_bytes(whole[: len(whole) // 2])

    events = list(iter_events(str(path)))

    assert 0 < len(events) < 2000
    # Nothing in the middle went missing: the survivors are a clean prefix.
    assert [e["flow_id"] for e in events] == list(range(len(events)))
    assert "truncated or corrupt" in capsys.readouterr().err


# --- stdin --------------------------------------------------------------------

class _OpenPipe:
    """A text pipe whose writer is still running: reading past *lines* fails.

    It has no .buffer, so the loader reads it as text, and anything that tries
    to drain it before yielding (as a whole-stdin read would) trips the alarm.
    """

    def __init__(self, lines):
        self._lines = iter(lines)

    def isatty(self):
        return False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return next(self._lines)
        except StopIteration:
            raise AssertionError("stdin was read past the event asked for") from None

    def read(self, *args):
        raise AssertionError("stdin was read whole instead of streamed")


def _binary_stdin(data: bytes):
    """A stdin with a real binary buffer, as a pipe has."""
    return io.TextIOWrapper(io.BufferedReader(io.BytesIO(data)), encoding="utf-8")


def test_piped_stdin_streams_instead_of_reading_whole(monkeypatch):
    """`tail -f eve.json | snitch` has to yield before the pipe ever closes."""
    monkeypatch.setattr(sys, "stdin", _OpenPipe([json.dumps(NATIVE) + "\n"] * 2))
    events = iter_events(None)
    assert next(events)["alert"]["signature"] == "ET TEST One"
    assert next(events)["alert"]["signature"] == "ET TEST One"


def test_pretty_printed_object_on_stdin_is_read_whole(monkeypatch, capsys):
    stream = io.StringIO(json.dumps(NATIVE, indent=2))
    stream.isatty = lambda: False
    monkeypatch.setattr(sys, "stdin", stream)
    assert len(list(iter_events(None))) == 1
    assert "Warning" not in capsys.readouterr().err


def test_bad_first_line_on_a_big_pipe_keeps_streaming(monkeypatch, capsys):
    """Past the blob ceiling a damaged head is a log, not a paste: warn and go on."""
    monkeypatch.setattr(loader, "MAX_BLOB_BYTES", 10)
    lines = ["<13>Mar 10 suricata: preamble\n"] + [json.dumps(NATIVE) + "\n"] * 3
    stream = io.StringIO("".join(lines))
    stream.isatty = lambda: False
    monkeypatch.setattr(sys, "stdin", stream)

    assert len(list(iter_events(None))) == 3
    assert "line 1" in capsys.readouterr().err


def test_gzip_arriving_on_stdin_is_decompressed(monkeypatch):
    """`cat eve.json.1.gz | snitch` works without a zcat in front."""
    body = "\n".join(json.dumps(NATIVE) for _ in range(3))
    monkeypatch.setattr(sys, "stdin", _binary_stdin(gzip.compress(body.encode("utf-8"))))
    assert len(list(iter_events(None))) == 3


def test_piped_stdin_gets_the_file_decoding_rules(monkeypatch):
    """A BOM is stripped and a corrupt byte is replaced, as for a file."""
    data = b"\xef\xbb\xbf" + json.dumps(NATIVE).encode() + b"\n" + b'{"bad": "\xff"}\n'
    monkeypatch.setattr(sys, "stdin", _binary_stdin(data))
    events = list(iter_events(None))
    assert events[0]["alert"]["signature"] == "ET TEST One"
    assert events[1]["bad"] == "\ufffd"


def test_stopping_early_leaves_stdin_open(monkeypatch):
    """--limit closes the loader part-way through; sys.stdin must survive it."""
    body = "\n".join(json.dumps(NATIVE) for _ in range(3))
    stdin = _binary_stdin(gzip.compress(body.encode("utf-8")))
    monkeypatch.setattr(sys, "stdin", stdin)

    events = iter_events(None)
    next(events)
    events.close()

    assert not stdin.buffer.closed
