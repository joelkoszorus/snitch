"""Tests for CLI-level behavior."""
import csv
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from snitch.cli import build_parser, main, use_color
from snitch.extractors import EVENT_TYPES

SAMPLE = str(Path(__file__).parent / "samples" / "kibana" / "alert1.json")


def run_cli(monkeypatch, capsys, *argv):
    """Invoke main() with *argv* and return (exit_code, stdout, stderr)."""
    monkeypatch.setattr(sys, "argv", ["snitch", *argv])
    code = 0
    try:
        main()
    except SystemExit as exc:
        code = exc.code or 0
    out, err = capsys.readouterr()
    return code, out, err


@pytest.fixture
def many_events(tmp_path):
    """A file of repeated alerts, for exercising --limit, --summary and filters."""
    events = []
    for i in range(6):
        events.append({
            "event_type": "alert",
            "timestamp": f"2026-03-10T04:0{i}:00.000000+0000",
            "src_ip": "203.0.113.9", "dest_ip": "10.0.0.5",
            "src_port": 1000 + i, "dest_port": 80, "proto": "TCP",
            "direction": "to_server",
            "community_id": "1:abc=",
            "alert": {
                "signature": "ET TEST Repeated" if i < 4 else "ET TEST Other",
                "signature_id": 1000 if i < 4 else 2000,
                "severity": 1 if i < 4 else 3,
                "category": "Test",
            },
        })
    path = tmp_path / "many.json"
    path.write_text(json.dumps(events), encoding="utf-8")
    return str(path)


class _Stream:
    """Minimal stdout stand-in with a controllable isatty()."""

    def __init__(self, tty: bool):
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


# --- Color decision -----------------------------------------------------------

def test_color_on_for_interactive_terminal(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert use_color(no_color_flag=False, stream=_Stream(tty=True)) is True


def test_color_off_when_not_a_tty(monkeypatch):
    """Piping to a file or pager must not inject ANSI escapes."""
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert use_color(no_color_flag=False, stream=_Stream(tty=False)) is False


def test_no_color_flag_wins_over_tty(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert use_color(no_color_flag=True, stream=_Stream(tty=True)) is False


def test_no_color_env_var_wins_over_tty(monkeypatch):
    """NO_COLOR disables color even on an interactive terminal."""
    monkeypatch.setenv("NO_COLOR", "1")
    assert use_color(no_color_flag=False, stream=_Stream(tty=True)) is False


@pytest.mark.parametrize("value", ["1", "true", "0", "no", "anything"])
def test_no_color_env_var_any_non_empty_value(monkeypatch, value):
    """Per no-color.org the value is irrelevant — presence alone disables color."""
    monkeypatch.setenv("NO_COLOR", value)
    assert use_color(no_color_flag=False, stream=_Stream(tty=True)) is False


def test_empty_no_color_env_var_is_ignored(monkeypatch):
    """An empty NO_COLOR must not disable color — the spec requires a non-empty value."""
    monkeypatch.setenv("NO_COLOR", "")
    assert use_color(no_color_flag=False, stream=_Stream(tty=True)) is True


def test_stream_without_isatty_is_treated_as_non_tty(monkeypatch):
    """A redirected stdout replacement may lack isatty(); fail safe to no color."""
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert use_color(no_color_flag=False, stream=object()) is False


# --- Parser defaults ----------------------------------------------------------

def test_parser_defaults():
    args = build_parser().parse_args([])
    assert args.paths == []
    assert args.format == "text"
    # Unset rather than "alert", since --host changes what the default is.
    assert args.event_type is None
    assert args.host is None
    assert args.no_color is False


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_every_registered_event_type_is_accepted(event_type):
    assert build_parser().parse_args(["--type", event_type]).event_type == event_type


@pytest.mark.parametrize("event_type", ["stats", "netflow", "alerts", "DNS"])
def test_unsupported_event_type_is_rejected(event_type):
    """A type with no extractor must fail loudly, not silently match nothing."""
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--type", event_type])


# --- End-to-end runs ----------------------------------------------------------

def test_missing_file_exits_1(monkeypatch, capsys, tmp_path):
    code, _, err = run_cli(monkeypatch, capsys, str(tmp_path / "nope.json"))
    assert code == 1
    assert "file not found" in err


def test_no_matches_exits_1(monkeypatch, capsys):
    code, _, err = run_cli(monkeypatch, capsys, SAMPLE, "--sig", "NOTHING MATCHES THIS")
    assert code == 1
    assert "No matching events" in err


def test_text_output_contains_enrichment(monkeypatch, capsys):
    code, out, _ = run_cli(monkeypatch, capsys, SAMPLE)
    assert code == 0
    assert "Signature ID" in out
    assert "MITRE Technique" in out
    assert "Known Exploited" in out
    assert "Community ID" in out


def test_single_event_has_no_index_header(monkeypatch, capsys):
    _, out, _ = run_cli(monkeypatch, capsys, SAMPLE)
    assert "EVENT #" not in out


def test_multiple_events_are_indexed(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events)
    assert out.count("EVENT #") == 6
    assert "EVENT #1" in out and "EVENT #6" in out


def test_limit_caps_output(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--limit", "2")
    assert out.count("EVENT #") == 2


def test_sig_filter_is_case_insensitive(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--sig", "et test repeated",
                        "--format", "json")
    assert len(json.loads(out)) == 4


def test_severity_filter_is_inclusive_of_more_severe(monkeypatch, capsys, many_events):
    """--severity 1 keeps only severity 1; --severity 3 keeps everything."""
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--severity", "1", "--format", "json")
    assert len(json.loads(out)) == 4
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--severity", "3", "--format", "json")
    assert len(json.loads(out)) == 6


def test_since_absolute_timestamp(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events,
                        "--since", "2026-03-10T04:03:00+0000", "--format", "json")
    assert len(json.loads(out)) == 3


def test_since_rejects_garbage_with_exit_2(monkeypatch, capsys):
    code, _, err = run_cli(monkeypatch, capsys, SAMPLE, "--since", "not-a-duration")
    assert code == 2
    assert "unrecognised --since" in err


def test_since_relative_duration_excludes_old_events(monkeypatch, capsys, many_events):
    """Fixtures are dated 2026-03, so a recent window correctly matches nothing."""
    code, _, err = run_cli(monkeypatch, capsys, many_events, "--since", "1h")
    assert code == 1
    assert "No matching events" in err


def test_summary_collapses_duplicates(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--summary", "--format", "json")
    rows = json.loads(out)
    assert len(rows) == 2
    assert rows[0]["Count"] == 4
    assert rows[0]["First Seen"] == "2026-03-10T04:00:00.000000+0000"
    assert rows[0]["Last Seen"] == "2026-03-10T04:03:00.000000+0000"


def test_summary_text_is_tabular(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--summary")
    assert out.splitlines()[0].startswith("Count")


def test_json_output_is_valid(monkeypatch, capsys):
    _, out, _ = run_cli(monkeypatch, capsys, SAMPLE, "--format", "json")
    record = json.loads(out)[0]
    assert record["event_type"] == "alert"
    assert record["key_details"]["Signature ID"] == 2034125


def test_ndjson_is_one_record_per_line(monkeypatch, capsys, many_events):
    code, out, _ = run_cli(monkeypatch, capsys, many_events, "--format", "ndjson")
    lines = out.splitlines()
    assert code == 0
    assert len(lines) == 6
    records = [json.loads(line) for line in lines]
    # The same records --format json puts in its array.
    _, array, _ = run_cli(monkeypatch, capsys, many_events, "--format", "json")
    assert records == json.loads(array)


def test_ndjson_honours_filters_and_no_iocs(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--format", "ndjson",
                        "--severity", "1", "--limit", "2", "--no-iocs")
    records = [json.loads(line) for line in out.splitlines()]
    assert len(records) == 2
    assert all("iocs" not in r for r in records)


def test_ndjson_summary_is_one_row_per_line(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--summary", "--format", "ndjson")
    rows = [json.loads(line) for line in out.splitlines()]
    assert [row["Count"] for row in rows] == [4, 2]


def test_ndjson_with_no_matches_prints_nothing(monkeypatch, capsys, many_events):
    code, out, err = run_cli(monkeypatch, capsys, many_events, "--format", "ndjson",
                             "--sig", "no such signature")
    assert code == 1
    assert out == ""
    assert "No matching events" in err


def test_list_prints_each_value_once(monkeypatch, capsys, tmp_path):
    lines = [_event_line(n) for n in (1, 2, 3)]
    lines.insert(1, lines[0].replace("185.220.101.47", "198.51.100.7"))
    path = tmp_path / "peers.ndjson"
    path.write_text("".join(lines), encoding="utf-8")
    code, out, _ = run_cli(monkeypatch, capsys, str(path), "--list", "suspicious ip")
    assert code == 0
    # First-seen order, each value once, and nothing but the values.
    assert out.splitlines() == ["185.220.101.47", "198.51.100.7"]


def test_list_splits_resolved_addresses(monkeypatch, capsys, tmp_path):
    path = tmp_path / "dns.ndjson"
    path.write_text(json.dumps({
        "event_type": "dns", "timestamp": "2026-03-10T00:00:00Z",
        "src_ip": "10.0.0.5", "dest_ip": "10.0.0.53",
        "dns": {"type": "answer", "rrname": "a.example", "rcode": "NOERROR",
                "answers": [{"rdata": "203.0.113.1"}, {"rdata": "203.0.113.2"}]},
    }) + "\n", encoding="utf-8")
    code, out, _ = run_cli(monkeypatch, capsys, str(path), "--type", "dns",
                           "--list", "Resolved Address")
    assert code == 0
    assert out.splitlines() == ["203.0.113.1", "203.0.113.2"]


def test_list_keeps_a_hostile_value_on_one_line(monkeypatch, capsys, tmp_path):
    path = tmp_path / "ua.ndjson"
    path.write_text(json.dumps({
        "event_type": "alert", "timestamp": "2026-03-10T00:00:00Z",
        "alert": {"signature": "ET TEST"},
        "http": {"http_user_agent": "evil\n203.0.113.66\x1b[2J"},
    }) + "\n", encoding="utf-8")
    _, out, _ = run_cli(monkeypatch, capsys, str(path), "--list", "User-Agent")
    assert out.splitlines() == ["evil\\n203.0.113.66\\x1b[2J"]


def test_list_names_the_iocs_seen_when_the_field_matches_none(monkeypatch, capsys, many_events):
    code, out, err = run_cli(monkeypatch, capsys, many_events, "--list", "JA3 Hash")
    assert code == 1
    assert out == ""
    assert "no matching event has an IOC named 'JA3 Hash'" in err
    assert "Suspicious IP" in err


def test_list_with_no_matching_events(monkeypatch, capsys, many_events):
    code, _, err = run_cli(monkeypatch, capsys, many_events, "--list", "Suspicious IP",
                           "--sig", "no such signature")
    assert code == 1
    assert "No matching events" in err


@pytest.mark.parametrize("extra", [
    ["--summary"], ["--no-iocs"], ["--format", "json"],
])
def test_list_rejects_options_that_contradict_it(monkeypatch, capsys, many_events, extra):
    code, _, err = run_cli(monkeypatch, capsys, many_events, "--list", "Suspicious IP", *extra)
    assert code == 2
    assert "--list" in err


def test_list_rejects_an_empty_name(monkeypatch, capsys, many_events):
    code, _, err = run_cli(monkeypatch, capsys, many_events, "--list", "  ")
    assert code == 2
    assert "needs the name of an IOC" in err


def test_fields_trims_text_to_the_names_given(monkeypatch, capsys):
    code, out, err = run_cli(monkeypatch, capsys, SAMPLE, "--no-color",
                             "--fields", "suspicious ip, CVE,alert signature")
    assert code == 0 and err == ""
    lines = [line.split(":")[0].strip() for line in out.splitlines() if line.startswith("  ")]
    # Case-insensitive, shown under their own names, in the order asked for
    # within each section: Key Details first, then IOCs.
    assert lines == ["CVE", "Alert Signature", "Suspicious IP"]


def test_fields_drops_a_section_left_empty(monkeypatch, capsys):
    _, out, _ = run_cli(monkeypatch, capsys, SAMPLE, "--no-color", "--fields", "Suspicious IP")
    assert "KEY DETAILS" not in out
    assert "Suspicious IP:" in out


def test_fields_orders_csv_columns_as_asked(monkeypatch, capsys):
    path = str(Path(__file__).parent / "samples" / "eve" / "tls_beacon.ndjson")
    _, out, _ = run_cli(monkeypatch, capsys, path, "--type", "tls", "--format", "csv",
                        "--fields", "JA3 Hash,Domain,Source IP")
    header = next(csv.reader(io.StringIO(out)))
    assert header == ["Event Type", "Timestamp", "JA3 Hash", "Domain", "Source IP"]


def test_fields_keeps_json_structure_and_nulls(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--format", "json",
                        "--fields", "Source Host,Suspicious IP")
    record = json.loads(out)[0]
    assert record["key_details"] == {"Source Host": None}
    assert record["iocs"] == {"Suspicious IP": "203.0.113.9"}
    assert record["event_type"] == "alert" and record["timestamp"]


def test_fields_selects_summary_columns(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--summary", "--format", "json",
                        "--fields", "signature,count")
    assert json.loads(out)[0] == {"Signature": "ET TEST Repeated", "Count": 4}


def test_fields_warns_about_a_name_no_event_carries(monkeypatch, capsys, many_events):
    code, out, err = run_cli(monkeypatch, capsys, many_events, "--format", "ndjson",
                             "--fields", "Suspicious IP,JA3 Hash")
    assert code == 0
    assert len(out.splitlines()) == 6
    assert "no matching event has a field named 'JA3 Hash'" in err
    assert "fields seen:" in err and "Alert Signature" in err


def test_fields_matching_nothing_at_all_fails(monkeypatch, capsys, many_events):
    code, _, err = run_cli(monkeypatch, capsys, many_events, "--fields", "Nope")
    assert code == 1
    assert "'Nope'" in err


@pytest.mark.parametrize("extra, message", [
    (["--fields", " , "], "needs at least one field name"),
    (["--fields", "Count,Sig", "--summary"], "unknown: Sig"),
    (["--fields", "Domain", "--list", "Domain"], "cannot be used with --fields"),
])
def test_fields_usage_errors(monkeypatch, capsys, many_events, extra, message):
    code, _, err = run_cli(monkeypatch, capsys, many_events, *extra)
    assert code == 2
    assert message in err


def test_csv_output_is_valid(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--format", "csv")
    rows = list(csv.DictReader(io.StringIO(out)))
    assert len(rows) == 6
    assert rows[0]["Alert Signature"] == "ET TEST Repeated"


def test_csv_drops_ioc_columns_with_no_iocs(monkeypatch, capsys, many_events):
    _, out, _ = run_cli(monkeypatch, capsys, many_events, "--format", "csv", "--no-iocs")
    assert "Suspicious IP" not in out.splitlines()[0]


def test_markdown_output_shape(monkeypatch, capsys):
    _, out, _ = run_cli(monkeypatch, capsys, SAMPLE, "--format", "markdown")
    assert out.startswith("### Event")
    assert "| Field | Value |" in out


def test_no_iocs_suppresses_section(monkeypatch, capsys):
    _, out, _ = run_cli(monkeypatch, capsys, SAMPLE, "--no-iocs")
    assert "IOCs" not in out


def test_stdin_is_used_when_no_file(monkeypatch, capsys, many_events):
    stream = io.StringIO(Path(many_events).read_text(encoding="utf-8"))
    stream.isatty = lambda: False
    monkeypatch.setattr(sys, "stdin", stream)
    _, out, _ = run_cli(monkeypatch, capsys, "--format", "json")
    assert len(json.loads(out)) == 6


def test_dash_reads_stdin(monkeypatch, capsys, many_events):
    stream = io.StringIO(Path(many_events).read_text(encoding="utf-8"))
    stream.isatty = lambda: False
    monkeypatch.setattr(sys, "stdin", stream)
    code, out, _ = run_cli(monkeypatch, capsys, "-", "--format", "json")
    assert code == 0
    assert len(json.loads(out)) == 6


def test_ctrl_c_exits_quietly(monkeypatch, capsys):
    """Ctrl+C is how a piped tail -f is stopped, so it is not a traceback."""
    import snitch.cli

    def interrupted():
        raise KeyboardInterrupt

    monkeypatch.setattr(snitch.cli, "_run", interrupted)
    code, _, err = run_cli(monkeypatch, capsys)
    assert code == 130
    assert err == ""


def test_closed_pipe_exits_quietly():
    """`snitch eve.json | head` must not end in a BrokenPipeError traceback.

    Needs a real pipe, so it runs snitch as a subprocess against a log big
    enough that the reader is gone long before the writer is done.
    """
    big = Path(__file__).parent / "samples" / "large" / "bulk_5k.ndjson.gz"
    src = str(Path(__file__).parent.parent / "src")
    env = {**os.environ, "PYTHONPATH": src + os.pathsep + os.environ.get("PYTHONPATH", "")}
    proc = subprocess.Popen(
        [sys.executable, "-m", "snitch.cli", str(big), "--no-color"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
    )
    assert proc.stdout.readline().startswith(b"---")
    proc.stdout.close()
    proc.wait(timeout=60)
    err = proc.stderr.read()
    proc.stderr.close()

    assert proc.returncode == 0, err
    assert b"Traceback" not in err
    assert b"Error" not in err


def test_unrelated_os_errors_are_not_swallowed(monkeypatch):
    """Only a closed stdout is treated as a clean exit; anything else surfaces."""
    import errno

    import snitch.cli

    def failing():
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(snitch.cli, "_run", failing)
    monkeypatch.setattr(sys, "argv", ["snitch"])
    with pytest.raises(PermissionError):
        main()


def test_type_ssh_runs_end_to_end(monkeypatch, capsys):
    path = str(Path(__file__).parent / "samples" / "eve" / "ssh_bruteforce.ndjson")
    code, out, _ = run_cli(monkeypatch, capsys, path, "--type", "ssh", "--format", "json")
    records = json.loads(out)
    assert code == 0
    assert len(records) == 8
    assert {r["event_type"] for r in records} == {"ssh"}


# --- Flag validation ----------------------------------------------------------

@pytest.mark.parametrize("value", ["0", "-1"])
def test_limit_below_one_is_a_usage_error(monkeypatch, capsys, value):
    """Used to fall through to "No matching events" and exit 1, blaming the log."""
    code, out, err = run_cli(monkeypatch, capsys, SAMPLE, "--limit", value)
    assert code == 2
    assert out == ""
    assert "--limit: must be at least 1" in err


def test_limit_must_be_a_number(monkeypatch, capsys):
    code, _, err = run_cli(monkeypatch, capsys, SAMPLE, "--limit", "ten")
    assert code == 2
    assert "invalid int value" in err


def test_limit_of_one_is_accepted(monkeypatch, capsys, many_events):
    code, out, _ = run_cli(monkeypatch, capsys, many_events, "--limit", "1", "--format", "json")
    assert code == 0
    assert len(json.loads(out)) == 1


@pytest.mark.parametrize("event_type", ["dns", "ssh", "flow"])
def test_sig_with_a_non_alert_type_is_a_usage_error(monkeypatch, capsys, event_type):
    """Only alerts carry a signature, so this could only ever match nothing."""
    code, out, err = run_cli(monkeypatch, capsys, SAMPLE, "--type", event_type, "--sig", "ET")
    assert code == 2
    assert out == ""
    assert f"cannot be used with --type {event_type}" in err


def test_sig_with_an_explicit_alert_type_still_filters(monkeypatch, capsys, many_events):
    code, out, _ = run_cli(monkeypatch, capsys, many_events, "--type", "alert",
                           "--sig", "et test repeated", "--format", "json")
    assert code == 0
    assert len(json.loads(out)) == 4


@pytest.mark.parametrize("value", ["0", "-2"])
def test_severity_below_one_is_a_usage_error(monkeypatch, capsys, value):
    """Suricata severity starts at 1, so anything lower could match nothing."""
    code, out, err = run_cli(monkeypatch, capsys, SAMPLE, "--severity", value)
    assert code == 2
    assert out == ""
    assert "--severity: must be at least 1" in err


@pytest.mark.parametrize("event_type", ["dns", "tls", "anomaly"])
def test_severity_with_a_non_alert_type_is_a_usage_error(monkeypatch, capsys, event_type):
    code, out, err = run_cli(monkeypatch, capsys, SAMPLE, "--type", event_type,
                             "--severity", "2")
    assert code == 2
    assert out == ""
    assert f"--severity filters on alert severity and cannot be used with --type {event_type}" in err


def test_severity_above_every_alert_keeps_them_all(monkeypatch, capsys, many_events):
    """No upper bound: rules can set any severity, and a high N means "all"."""
    code, out, _ = run_cli(monkeypatch, capsys, many_events, "--severity", "255",
                           "--format", "json")
    assert code == 0
    assert len(json.loads(out)) == 6


# --- Audit fixes --------------------------------------------------------------

class _LivePipe:
    """stdin whose writer is still running: one event now, nothing after it yet."""

    def __init__(self, first_line):
        self._lines = iter([first_line])

    def isatty(self):
        return False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return next(self._lines)
        except StopIteration:
            raise AssertionError("read on past --limit; a live pipe would block here") from None


def test_limit_stops_without_reading_ahead(monkeypatch, capsys):
    line = json.dumps({"event_type": "alert", "timestamp": "2026-03-10T00:00:00Z",
                       "alert": {"signature": "ET TEST"}}) + "\n"
    monkeypatch.setattr(sys, "stdin", _LivePipe(line))
    code, out, _ = run_cli(monkeypatch, capsys, "--limit", "1", "--format", "json")
    assert code == 0
    assert len(json.loads(out)) == 1


def test_no_iocs_applies_to_json(monkeypatch, capsys):
    _, out, _ = run_cli(monkeypatch, capsys, SAMPLE, "--format", "json", "--no-iocs")
    [record] = json.loads(out)
    assert "iocs" not in record
    assert record["key_details"]["Alert Signature"]


def test_no_iocs_csv_keeps_key_details_that_share_an_ioc_name(monkeypatch, capsys):
    path = str(Path(__file__).parent / "samples" / "eve" / "http_webshell.ndjson")
    _, out, _ = run_cli(monkeypatch, capsys, path, "--type", "http", "--limit", "1",
                        "--format", "csv", "--no-iocs")
    header = next(csv.reader(io.StringIO(out)))
    assert "URL Path" in header and "User-Agent" in header
    assert "Suspicious IP" not in header


def test_missing_timestamp_reads_unknown(monkeypatch, capsys, tmp_path):
    path = tmp_path / "nots.ndjson"
    path.write_text('{"event_type": "alert", "alert": {"signature": "x"}}\n', encoding="utf-8")
    _, out, _ = run_cli(monkeypatch, capsys, str(path), "--no-color")
    assert "[alert]  unknown" in out
    assert "None" not in out


def test_directory_without_logs_is_an_error(monkeypatch, capsys, tmp_path):
    (tmp_path / "fast.log").write_text("not eve\n", encoding="utf-8")
    code, _, err = run_cli(monkeypatch, capsys, str(tmp_path))
    assert code == 1
    assert "no JSON logs in directory" in err


def test_unreadable_file_is_an_error_not_a_traceback(monkeypatch, capsys):
    def denied(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "open", denied)
    code, _, err = run_cli(monkeypatch, capsys, SAMPLE)
    assert code == 1
    assert "cannot read" in err and "Permission denied" in err


def test_since_out_of_range_is_a_usage_error(monkeypatch, capsys):
    code, _, err = run_cli(monkeypatch, capsys, SAMPLE, "--since", "99999999d")
    assert code == 2
    assert "out of range" in err


# --- Live pipes: tail -f | snitch ---------------------------------------------

def _event_line(n):
    return json.dumps({"event_type": "alert", "timestamp": f"2026-03-10T00:00:0{n}Z",
                       "src_ip": "185.220.101.47", "dest_ip": "10.0.0.5",
                       "alert": {"signature": f"ET TEST {n}", "severity": 1}}) + "\n"


class _TailPipe:
    """A piped `tail -f`: some events, then the analyst presses Ctrl+C.

    Records what had been written to stdout by the time snitch came back for
    more, which is what tells streaming apart from holding events back.
    """

    def __init__(self, count):
        self._lines = [_event_line(n) for n in range(1, count + 1)]
        self.output_when_blocked = None

    def isatty(self):
        return False

    def __iter__(self):
        return self

    def __next__(self):
        if self._lines:
            return self._lines.pop(0)
        self.output_when_blocked = sys.stdout.getvalue()
        raise KeyboardInterrupt


def test_piped_text_prints_each_event_before_waiting_for_the_next(monkeypatch, capsys):
    pipe = _TailPipe(1)
    monkeypatch.setattr(sys, "stdin", pipe)
    code, out, _ = run_cli(monkeypatch, capsys, "--no-color")
    # The one event was on screen while snitch sat waiting for a second.
    assert "ET TEST 1" in pipe.output_when_blocked
    # Numbered, since on a live pipe there is no knowing whether more will come.
    assert "EVENT #1" in out
    assert code == 130


def test_piped_ndjson_prints_each_event_before_waiting_for_the_next(monkeypatch, capsys):
    pipe = _TailPipe(2)
    monkeypatch.setattr(sys, "stdin", pipe)
    code, out, _ = run_cli(monkeypatch, capsys, "--format", "ndjson")
    # Both lines were already written while snitch sat waiting for a third,
    # which is what lets `tail -f | snitch --format ndjson | jq` keep up.
    assert len(pipe.output_when_blocked.splitlines()) == 2
    assert len(out.splitlines()) == 2
    assert code == 130


def test_piped_list_prints_each_value_before_waiting_for_the_next(monkeypatch, capsys):
    pipe = _TailPipe(1)
    monkeypatch.setattr(sys, "stdin", pipe)
    code, _, _ = run_cli(monkeypatch, capsys, "--list", "Suspicious IP")
    assert pipe.output_when_blocked == "185.220.101.47\n"
    assert code == 130


def test_limit_one_is_never_numbered(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", _TailPipe(3))
    code, out, _ = run_cli(monkeypatch, capsys, "--no-color", "--limit", "1")
    assert code == 0
    assert "EVENT #" not in out
    assert out.count("ET TEST") == 1


@pytest.mark.parametrize("fmt", ["json", "ndjson", "csv", "markdown"])
def test_ctrl_c_still_prints_what_was_collected(monkeypatch, capsys, fmt):
    monkeypatch.setattr(sys, "stdin", _TailPipe(2))
    code, out, _ = run_cli(monkeypatch, capsys, "--format", fmt)
    assert code == 130
    assert "ET TEST 1" in out and "ET TEST 2" in out


def test_ctrl_c_still_prints_the_summary(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", _TailPipe(2))
    code, out, _ = run_cli(monkeypatch, capsys, "--summary", "--format", "json")
    assert code == 130
    assert {row["Signature"] for row in json.loads(out)} == {"ET TEST 1", "ET TEST 2"}


def test_ctrl_c_before_any_event_is_not_reported_as_no_matches(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", _TailPipe(0))
    code, out, err = run_cli(monkeypatch, capsys, "--format", "json")
    assert code == 130
    assert out == ""
    assert "No matching events" not in err


def test_version_is_declared_once_in_agreement():
    """pyproject.toml and snitch.__version__ must not drift apart on a bump."""
    import re

    from snitch import __version__

    pyproject = (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    declared = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE).group(1)
    assert declared == __version__


def test_changelog_has_an_entry_for_the_current_version():
    from snitch import __version__

    changelog = (Path(__file__).parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{__version__}]" in changelog
