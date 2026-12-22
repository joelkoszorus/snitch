"""--host and --type all: everything one machine did, across event types."""
import json
import sys
from pathlib import Path

import pytest

from snitch.cli import main
from snitch.timeutil import chronological

EVE = Path(__file__).parent / "samples" / "eve"
MIXED = str(EVE / "mixed_session.ndjson")
INFECTED = "10.20.5.31"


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


def event(minute, event_type="dns", src="10.0.0.5", dest="185.220.101.47", **extra):
    return {"event_type": event_type, "src_ip": src, "dest_ip": dest,
            "timestamp": f"2026-03-10T04:{minute:02d}:00.000000+0000", **extra}


@pytest.fixture
def write_log(tmp_path):
    def write(*events):
        path = tmp_path / "eve.json"
        path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        return str(path)
    return write


def records(out):
    return [json.loads(line) for line in out.splitlines()]


def minutes(out):
    return [int(r["timestamp"][14:16]) for r in records(out)]


# --- --type all ---------------------------------------------------------------

def test_type_all_reads_every_supported_type(monkeypatch, capsys):
    code, out, err = run_cli(monkeypatch, capsys, MIXED, "--type", "all", "--format", "ndjson")
    assert code == 0
    assert {r["event_type"] for r in records(out)} == {
        "alert", "anomaly", "dns", "fileinfo", "flow", "http", "ssh", "tls"}
    # The stats record is an engine report, not traffic that was left out.
    assert err == ""


def test_type_all_heads_each_event_with_its_own_type(monkeypatch, capsys):
    code, out, _ = run_cli(monkeypatch, capsys, MIXED, "--type", "all", "--no-color")
    assert code == 0
    assert "[alert]" in out and "[dns]" in out and "[all]" not in out


def test_type_all_keeps_log_order(monkeypatch, capsys, write_log):
    """Without --host it streams, so nothing is held back to be sorted."""
    log = write_log(event(3), event(1), event(2))
    _, out, _ = run_cli(monkeypatch, capsys, log, "--type", "all", "--format", "ndjson")
    assert minutes(out) == [3, 1, 2]


@pytest.mark.parametrize("fmt", ["text", "json", "markdown", "csv"])
def test_type_all_renders_in_every_format(monkeypatch, capsys, fmt):
    code, out, _ = run_cli(monkeypatch, capsys, MIXED, "--type", "all", "--format", fmt)
    assert code == 0
    assert "fileinfo" in out and "ssh" in out


def test_the_default_is_still_alerts_only(monkeypatch, capsys):
    _, out, _ = run_cli(monkeypatch, capsys, MIXED, "--format", "ndjson")
    assert {r["event_type"] for r in records(out)} == {"alert"}


def test_unreadable_types_are_named_not_dropped_silently(monkeypatch, capsys, write_log):
    log = write_log(event(1), event(2, "smb"), event(3, "smb"), event(4, "rdp"),
                    event(5, "smb", src="10.0.0.99"))
    code, out, err = run_cli(monkeypatch, capsys, log, "--host", "10.0.0.5", "--format", "ndjson")
    assert code == 0
    assert minutes(out) == [1]
    # Only this host's events are counted.
    assert "left out events of types it cannot read: rdp (1), smb (2)" in err


def test_unreadable_types_are_named_when_list_finds_nothing(monkeypatch, capsys, write_log):
    log = write_log(event(1), event(2, "smb"))
    code, out, err = run_cli(monkeypatch, capsys, log, "--host", "10.0.0.5", "--list", "JA3 Hash")
    assert (code, out) == (1, "")
    assert err.count("smb (1)") == 1
    assert "no matching event has an IOC named" in err


def test_a_single_type_does_not_report_the_others(monkeypatch, capsys, write_log):
    log = write_log(event(1), event(2, "smb"))
    _, _, err = run_cli(monkeypatch, capsys, log, "--type", "dns")
    assert err == ""


def test_a_malformed_event_type_does_not_crash(monkeypatch, capsys, write_log):
    log = write_log(event(1), event(2, ["dns"]))
    code, out, _ = run_cli(monkeypatch, capsys, log, "--type", "all", "--format", "ndjson")
    assert code == 0
    assert minutes(out) == [1]


# --- --host -------------------------------------------------------------------

def test_host_covers_every_type_in_time_order(monkeypatch, capsys):
    code, out, _ = run_cli(monkeypatch, capsys, str(EVE), "--host", INFECTED, "--format", "ndjson")
    assert code == 0
    found = records(out)
    assert {r["event_type"] for r in found} == {"alert", "dns", "flow", "ssh", "tls"}
    assert [r["timestamp"] for r in found] == sorted(r["timestamp"] for r in found)
    for r in found:
        assert INFECTED in (r["key_details"]["Source IP"], r["key_details"]["Destination IP"])


def test_host_matches_either_end_and_no_near_misses(monkeypatch, capsys, write_log):
    log = write_log(event(1), event(2, src="185.220.101.47", dest="10.0.0.5"),
                    event(3, src="10.0.0.50"), event(4, src=None, dest=None))
    _, out, _ = run_cli(monkeypatch, capsys, log, "--host", "10.0.0.5", "--format", "ndjson")
    assert minutes(out) == [1, 2]


def test_host_sorts_across_files_in_any_order(monkeypatch, capsys, tmp_path):
    new, old = tmp_path / "new.json", tmp_path / "old.json"
    new.write_text(json.dumps(event(9)) + "\n", encoding="utf-8")
    old.write_text(json.dumps(event(2)) + "\n", encoding="utf-8")
    _, out, _ = run_cli(monkeypatch, capsys, str(new), str(old),
                        "--host", "10.0.0.5", "--format", "ndjson")
    assert minutes(out) == [2, 9]


@pytest.mark.parametrize("extra", [(), ("--summary",)])
def test_limit_keeps_the_earliest_events(monkeypatch, capsys, write_log, extra):
    log = write_log(event(3), event(1), event(2))
    _, out, _ = run_cli(monkeypatch, capsys, log, "--host", "10.0.0.5",
                        "--limit", "2", "--format", "ndjson", *extra)
    if extra:
        [row] = records(out)
        assert row["Count"] == 2
        assert "04:02" in row["Last Seen"]
    else:
        assert minutes(out) == [1, 2]


def test_host_narrows_to_one_type(monkeypatch, capsys):
    _, out, _ = run_cli(monkeypatch, capsys, str(EVE), "--host", INFECTED,
                        "--type", "alert", "--severity", "1", "--format", "ndjson")
    assert [r["event_type"] for r in records(out)] == ["alert"]


def test_host_matches_ipv6_in_any_spelling(monkeypatch, capsys, write_log):
    """Suricata writes IPv6 out in full; an analyst types the short form."""
    log = write_log(event(1, src="2001:0db8:0000:0000:0000:0000:0000:0001"))
    code, out, _ = run_cli(monkeypatch, capsys, log, "--host", "2001:DB8::1", "--format", "ndjson")
    assert code == 0
    assert minutes(out) == [1]


def test_host_matches_a_name_the_sensor_recorded(monkeypatch, capsys, write_log):
    log = write_log(event(1, src=None, source={"domain": "Office-Laptop"}), event(2))
    _, out, _ = run_cli(monkeypatch, capsys, log, "--host", "office-laptop", "--format", "ndjson")
    assert minutes(out) == [1]


def test_host_with_no_events(monkeypatch, capsys):
    code, out, err = run_cli(monkeypatch, capsys, MIXED, "--host", "10.99.99.99")
    assert (code, out) == (1, "")
    assert "No matching events" in err


@pytest.mark.parametrize("value", ["10.0.0.256", "10.0.0", "10.0.0.0/24", "10.0.0.5:443", " "])
def test_host_rejects_what_could_never_match(monkeypatch, capsys, value):
    code, out, err = run_cli(monkeypatch, capsys, MIXED, "--host", value)
    assert (code, out) == (2, "")
    assert "--host: expected one IP address or host name" in err


@pytest.mark.parametrize("flag, value", [("--severity", "1"), ("--sig", "ET")])
def test_alert_filters_with_host_say_how_to_fix_it(monkeypatch, capsys, flag, value):
    code, _, err = run_cli(monkeypatch, capsys, MIXED, "--host", INFECTED, flag, value)
    assert code == 2
    assert flag in err and "add --type alert" in err


# --- Interrupted and live input -----------------------------------------------

class _TailPipe:
    """A piped `tail -f` of out-of-order events, then Ctrl+C."""

    def __init__(self):
        self._lines = [json.dumps(event(m)) + "\n" for m in (3, 1)]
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


def test_host_on_a_live_pipe_does_not_wait_to_sort(monkeypatch, capsys):
    pipe = _TailPipe()
    monkeypatch.setattr(sys, "stdin", pipe)
    code, _, _ = run_cli(monkeypatch, capsys, "--host", "10.0.0.5", "--format", "ndjson")
    assert minutes(pipe.output_when_blocked) == [3, 1]
    assert code == 130


def test_ctrl_c_while_reading_a_file_shows_what_was_found(monkeypatch, capsys, write_log):
    def interrupted(source):
        yield event(3)
        yield event(1)
        raise KeyboardInterrupt

    monkeypatch.setattr("snitch.loader.iter_events", interrupted)
    code, out, _ = run_cli(monkeypatch, capsys, write_log(event(1)),
                           "--host", "10.0.0.5", "--format", "ndjson")
    assert code == 130
    assert minutes(out) == [1, 3]


def test_chronological_compares_instants_and_puts_undated_last():
    undated, late, early = (
        {"timestamp": None},
        {"timestamp": "2026-03-10T05:00:00.000000+0000"},
        {"timestamp": "2026-03-10T06:00:00.000000+0200"},
    )
    assert chronological([undated, late, early]) == [early, late, undated]
