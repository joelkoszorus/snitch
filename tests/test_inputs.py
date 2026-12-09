"""Reading several inputs at once: files, directories, wildcards, and stdin.

A sensor's log directory holds eve.json beside its rotations and beside files
that are not EVE at all, and an analyst points snitch at the lot. These tests
pin down what gets read, in what order, and what stops the run up front.
"""
import gzip
import io
import json
import os
import sys
from pathlib import Path

import pytest

from snitch import loader
from snitch.cli import main
from snitch.loader import InputError, expand_inputs, iter_events


def _event(signature, n=0):
    return json.dumps({
        "event_type": "alert",
        "timestamp": f"2026-03-10T00:00:{n:02d}Z",
        "src_ip": "185.220.101.47", "dest_ip": "10.0.0.5",
        "alert": {"signature": signature, "severity": 1},
    }) + "\n"


def _write(path: Path, *signatures, mtime=None, compress=False):
    body = "".join(_event(sig, i) for i, sig in enumerate(signatures))
    if compress:
        path.write_bytes(gzip.compress(body.encode("utf-8")))
    else:
        path.write_text(body, encoding="utf-8")
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


@pytest.fixture
def log_dir(tmp_path):
    """A Suricata log directory: eve.json, two rotations, and non-EVE files."""
    base = 1_760_000_000
    _write(tmp_path / "eve.json", "ET NEWEST", mtime=base + 300)
    _write(tmp_path / "eve.json.1", "ET MIDDLE", mtime=base + 200)
    _write(tmp_path / "eve.json.2.gz", "ET OLDEST", mtime=base + 100, compress=True)
    (tmp_path / "fast.log").write_text("03/10 [**] not EVE [**]\n", encoding="utf-8")
    (tmp_path / "stats.log").write_text("Date: 3/10/2026\n", encoding="utf-8")
    (tmp_path / "files").mkdir()
    _write(tmp_path / "files" / "nested.json", "ET NESTED")
    return tmp_path


def _signatures(sources):
    return [raw["alert"]["signature"] for source in sources for raw in iter_events(source)]


def run_cli(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["snitch", *argv])
    code = 0
    try:
        main()
    except SystemExit as exc:
        code = exc.code or 0
    out, err = capsys.readouterr()
    return code, out, err


# --- Directories --------------------------------------------------------------

def test_directory_reads_rotations_oldest_first(log_dir):
    sources = expand_inputs([str(log_dir)])
    assert [Path(s).name for s in sources] == ["eve.json.2.gz", "eve.json.1", "eve.json"]
    assert _signatures(sources) == ["ET OLDEST", "ET MIDDLE", "ET NEWEST"]


def test_directory_skips_non_eve_files_and_subdirectories(log_dir):
    names = {Path(s).name for s in expand_inputs([str(log_dir)])}
    assert not names & {"fast.log", "stats.log", "files", "nested.json"}


@pytest.mark.parametrize("name", ["alerts.ndjson", "export.jsonl", "EVE.JSON", "eve-2026.json.gz"])
def test_directory_recognises_other_log_names(tmp_path, name):
    _write(tmp_path / name, "ET X")
    assert [Path(s).name for s in expand_inputs([str(tmp_path)])] == [name]


def test_directory_without_logs_is_an_error(tmp_path):
    (tmp_path / "fast.log").write_text("x\n", encoding="utf-8")
    with pytest.raises(InputError, match="no JSON logs in directory"):
        expand_inputs([str(tmp_path)])


def test_unreadable_file_in_a_directory_is_skipped_with_a_warning(log_dir, monkeypatch, capsys):
    """A log directory often holds root-only files; they must not stop the run."""
    real_open = Path.open

    def guarded(self, *args, **kwargs):
        if self.name == "eve.json.1":
            raise PermissionError(13, "Permission denied")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded)
    names = [Path(s).name for s in expand_inputs([str(log_dir)])]
    assert names == ["eve.json.2.gz", "eve.json"]
    assert "skipping" in capsys.readouterr().err


# --- Files and wildcards ------------------------------------------------------

def test_named_files_are_read_in_the_order_given(tmp_path):
    first = _write(tmp_path / "b.json", "ET B")
    second = _write(tmp_path / "a.json", "ET A")
    assert _signatures(expand_inputs([str(first), str(second)])) == ["ET B", "ET A"]


def test_a_file_named_twice_is_read_once(log_dir):
    sources = expand_inputs([str(log_dir / "eve.json"), str(log_dir)])
    assert [Path(s).name for s in sources] == ["eve.json", "eve.json.2.gz", "eve.json.1"]


def test_wildcards_are_expanded_when_the_shell_did_not(log_dir):
    """PowerShell passes eve.json* through literally."""
    names = [Path(s).name for s in expand_inputs([str(log_dir / "eve.json*")])]
    assert names == ["eve.json", "eve.json.1", "eve.json.2.gz"]


def test_wildcard_matching_nothing_is_an_error(tmp_path):
    with pytest.raises(InputError, match="no files match"):
        expand_inputs([str(tmp_path / "eve.json*")])


def test_missing_file_is_an_error(tmp_path):
    with pytest.raises(InputError, match="file not found"):
        expand_inputs([str(tmp_path / "nope.json")])


def test_unreadable_named_file_is_an_error(tmp_path, monkeypatch):
    path = _write(tmp_path / "eve.json", "ET X")

    def denied(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "open", denied)
    with pytest.raises(InputError, match="cannot read"):
        expand_inputs([str(path)])


# --- stdin ----------------------------------------------------------------------

def test_no_paths_means_stdin():
    assert expand_inputs([]) == [None]


def test_dash_takes_its_place_among_files(tmp_path):
    path = _write(tmp_path / "eve.json", "ET X")
    assert expand_inputs([str(path), "-"]) == [str(path), None]


def test_dash_twice_is_a_usage_error():
    with pytest.raises(InputError) as info:
        expand_inputs(["-", "-"])
    assert info.value.usage


# --- End to end -----------------------------------------------------------------

def test_cli_reads_a_whole_log_directory(monkeypatch, capsys, log_dir):
    code, out, _ = run_cli(monkeypatch, capsys, str(log_dir), "--format", "json")
    assert code == 0
    assert [r["key_details"]["Alert Signature"] for r in json.loads(out)] == [
        "ET OLDEST", "ET MIDDLE", "ET NEWEST",
    ]


def test_cli_mixes_files_and_stdin(monkeypatch, capsys, tmp_path):
    path = _write(tmp_path / "eve.json", "ET FILE")
    stream = io.StringIO(_event("ET PIPED"))
    stream.isatty = lambda: False
    monkeypatch.setattr(sys, "stdin", stream)
    code, out, _ = run_cli(monkeypatch, capsys, "-", str(path), "--format", "json")
    assert code == 0
    assert [r["key_details"]["Alert Signature"] for r in json.loads(out)] == ["ET PIPED", "ET FILE"]


def test_cli_checks_every_path_before_printing_anything(monkeypatch, capsys, tmp_path):
    good = _write(tmp_path / "eve.json", "ET X")
    code, out, err = run_cli(monkeypatch, capsys, str(good), str(tmp_path / "typo.json"))
    assert code == 1
    assert out == ""
    assert "file not found" in err


def test_cli_dash_twice_exits_2(monkeypatch, capsys):
    code, _, err = run_cli(monkeypatch, capsys, "-", "-")
    assert code == 2
    assert "only be read once" in err


def test_limit_spans_files_and_stops_reading(monkeypatch, capsys, tmp_path):
    first = _write(tmp_path / "a.json", "ET A1", "ET A2")
    second = _write(tmp_path / "b.json", "ET B1")
    opened = []
    real = loader._iter_file

    def tracking(path):
        opened.append(Path(path).name)
        return real(path)

    monkeypatch.setattr(loader, "_iter_file", tracking)
    code, out, _ = run_cli(monkeypatch, capsys, str(first), str(second),
                           "--limit", "2", "--format", "json")
    assert code == 0
    assert len(json.loads(out)) == 2
    assert opened == ["a.json"], "the second file must not be opened once --limit is met"


def test_summary_spans_files(monkeypatch, capsys, tmp_path):
    first = _write(tmp_path / "a.json", "ET SAME")
    second = _write(tmp_path / "b.json", "ET SAME")
    code, out, _ = run_cli(monkeypatch, capsys, str(first), str(second),
                           "--summary", "--format", "json")
    assert code == 0
    [row] = json.loads(out)
    assert row["Count"] == 2


def test_warnings_name_the_file(monkeypatch, capsys, tmp_path):
    good = _write(tmp_path / "good.json", "ET X")
    bad = tmp_path / "bad.json"
    bad.write_text(_event("ET Y") + "{not json\n", encoding="utf-8")
    _, _, err = run_cli(monkeypatch, capsys, str(good), str(bad), "--format", "json")
    assert f"{bad}: skipping malformed JSON on line 2" in err
    assert str(good) not in err
