"""Tests for EVE JSON loading across the supported input shapes."""
import json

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
