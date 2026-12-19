"""Tests for the text, JSON, Markdown, and CSV renderers."""
import csv
import io
import json
import re

from snitch.formatter import (
    column_union, flatten_record, render_csv, render_json, render_markdown,
    render_ndjson_line, render_table_markdown, render_table_text, render_text,
)

KEY_DETAILS = {
    "Alert Signature": "ET TEST Something",
    "Severity": 1,
    "Category": None,          # must be skipped
    "Source IP": "203.0.113.9",
}
IOCS = {"Suspicious IP": "203.0.113.9", "Community ID": "1:abc="}

RECORD = {
    "event_type": "alert",
    "timestamp": "2026-03-10T04:07:43.014112+0000",
    "key_details": KEY_DETAILS,
    "iocs": IOCS,
}


# --- Text ---------------------------------------------------------------------

def test_text_skips_none_values():
    out = render_text(1, "alert", "TS", KEY_DETAILS, IOCS, color=False)
    assert "Alert Signature" in out
    assert "Category" not in out


def test_text_omits_key_details_heading_when_nothing_to_show():
    out = render_text(1, "alert", "TS", {"Category": None}, IOCS, color=False)
    assert "KEY DETAILS" not in out
    # No blank line left hanging between the header and the IOCs.
    assert "-\nIOCs" in out


def test_text_without_color_has_no_escapes():
    out = render_text(1, "alert", "TS", KEY_DETAILS, IOCS, color=False)
    assert "\033" not in out


def test_text_with_color_has_escapes():
    out = render_text(1, "alert", "TS", KEY_DETAILS, IOCS, color=True)
    assert "\033" in out


def test_text_index_shown_only_when_requested():
    assert "EVENT #3" in render_text(3, "alert", "TS", KEY_DETAILS, IOCS,
                                     color=False, show_index=True)
    assert "EVENT #" not in render_text(1, "alert", "TS", KEY_DETAILS, IOCS,
                                        color=False, show_index=False)


def test_text_iocs_suppressed():
    out = render_text(1, "alert", "TS", KEY_DETAILS, IOCS, show_iocs=False, color=False)
    assert "IOCs" not in out
    assert "Community ID" not in out


def test_text_omits_ioc_section_when_empty():
    out = render_text(1, "alert", "TS", KEY_DETAILS, {}, color=False)
    assert "IOCs" not in out


# --- JSON ---------------------------------------------------------------------

def test_json_roundtrips():
    parsed = json.loads(render_json([RECORD]))
    assert parsed[0]["key_details"]["Severity"] == 1
    # Unlike text, JSON keeps nulls so consumers see a stable schema.
    assert parsed[0]["key_details"]["Category"] is None


# --- NDJSON -------------------------------------------------------------------

def test_ndjson_line_roundtrips_like_json():
    line = render_ndjson_line(RECORD)
    assert json.loads(line) == json.loads(render_json([RECORD]))[0]


def test_ndjson_line_is_one_line_whatever_the_values_hold():
    hostile = {**RECORD, "iocs": {"User-Agent": "a\nb\r\nc\u2028d\x1b[2J"}}
    line = render_ndjson_line(hostile)
    assert line.splitlines() == [line]
    assert json.loads(line)["iocs"]["User-Agent"] == "a\nb\r\nc\u2028d\x1b[2J"
    assert "\x1b" not in line


# --- Row helpers --------------------------------------------------------------

def test_flatten_record_merges_sections():
    row = flatten_record(RECORD)
    assert row["Event Type"] == "alert"
    assert row["Alert Signature"] == "ET TEST Something"
    assert row["Community ID"] == "1:abc="


def test_column_union_preserves_order_and_appends_new():
    cols = column_union([{"a": 1, "b": 2}, {"a": 3, "c": 4}])
    assert cols == ["a", "b", "c"]


# --- Markdown -----------------------------------------------------------------

def test_markdown_has_tables_and_heading():
    out = render_markdown([RECORD])
    assert out.startswith("### Event")
    assert "| Field | Value |" in out
    assert "| Indicator | Value |" in out
    assert "ET TEST Something" in out


def test_markdown_skips_none_and_respects_no_iocs():
    assert "Category" not in render_markdown([RECORD])
    assert "IOCs" not in render_markdown([RECORD], show_iocs=False)


def test_markdown_numbers_multiple_events():
    out = render_markdown([RECORD, RECORD])
    assert "### Event 1" in out and "### Event 2" in out


def test_markdown_is_ascii_only():
    """Output may hit a narrow-encoding stream; do not add non-ASCII of our own."""
    render_markdown([RECORD]).encode("ascii")


def test_markdown_escapes_pipes():
    record = dict(RECORD, key_details={"Alert Signature": "a | b"}, iocs={})
    assert r"a \| b" in render_markdown([record])


def test_markdown_empty_input():
    assert render_markdown([]) == "_No matching events._"


# --- CSV ----------------------------------------------------------------------

def test_csv_parses_with_stable_header():
    rows = [flatten_record(RECORD)]
    parsed = list(csv.DictReader(io.StringIO(render_csv(rows))))
    assert len(parsed) == 1
    assert parsed[0]["Alert Signature"] == "ET TEST Something"
    assert parsed[0]["Severity"] == "1"


def test_csv_header_covers_columns_only_later_rows_have():
    out = render_csv([{"a": 1}, {"a": 2, "b": 3}])
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert parsed[0]["b"] == ""
    assert parsed[1]["b"] == "3"


def test_csv_quotes_embedded_commas():
    out = render_csv([{"Signature": "one, two"}])
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert parsed[0]["Signature"] == "one, two"


# --- Tables -------------------------------------------------------------------

def test_table_text_aligns_and_includes_values():
    out = render_table_text([{"Count": 2, "Signature": "abc"}], ["Count", "Signature"])
    lines = out.splitlines()
    assert lines[0].startswith("Count")
    assert "abc" in lines[2]


def test_table_text_empty():
    assert render_table_text([]) == "No matching events."


def test_table_markdown_shape():
    out = render_table_markdown([{"Count": 2}], ["Count"])
    assert out.splitlines()[0] == "| Count |"
    assert out.splitlines()[1] == "| --- |"


# --- Attacker-controlled values -----------------------------------------------
# Nearly every value rendered came off the wire, so each renderer must keep it
# from acting on the analyst's terminal, spreadsheet, or ticketing system.

from snitch.formatter import safe_text  # noqa: E402

HOSTILE_UA = "\x1b]0;pwned\x07\x1b[2J"


def test_safe_text_makes_control_characters_visible():
    assert safe_text(HOSTILE_UA) == "\\x1b]0;pwned\\x07\\x1b[2J"
    assert safe_text("a\nb\rc\td") == "a\\nb\\rc\\td"
    assert safe_text("\x9b31m") == "\\x9b31m"          # C1 CSI
    assert safe_text("evil‮gnp.exe") == "evil\\u202egnp.exe"  # direction override


def test_safe_text_leaves_ordinary_text_alone():
    for text in ("ET SCAN Nmap", "café", "日本語", "OpenSSH_7.2p2 Ubuntu", 42):
        assert safe_text(text) == str(text)


def test_text_output_cannot_reach_the_terminal():
    out = render_text(1, "alert", "2026\x1b[2J", {"User-Agent": HOSTILE_UA},
                      {"URL Path": "/a\nFake-Row: x"}, color=False)
    assert "\x1b" not in out and "\x07" not in out
    assert "\\x1b[2J" in out
    # A newline in a value must not forge an extra line of output.
    assert "Fake-Row" in out and "\nFake-Row" not in out


def test_table_text_cannot_reach_the_terminal():
    out = render_table_text([{"Signature": "ET x \x1b[31mRED"}])
    assert "\x1b" not in out
    assert "\\x1b[31mRED" in out


def test_markdown_neutralises_links_images_and_html():
    hostile = "![t](https://evil.example/p.png) <img src=x onerror=alert(1)> [click](https://evil.example)"
    md = render_markdown([{**RECORD, "iocs": {"User-Agent": hostile}}])
    ioc_section = md.split("**IOCs**")[1]
    # Every syntax character survives only behind a backslash.
    assert not re.search(r"(?<!\\)[<>\[\]!]", ioc_section)
    assert "\\<img" in md and "\\!\\[t\\]" in md


def test_markdown_keeps_underscores_literal():
    """Unescaped, a_b_c renders as "abc", corrupting a copied indicator."""
    md = render_markdown([{**RECORD, "key_details": {"Client Software": "OpenSSH_7.2_p2"}}])
    assert "OpenSSH\\_7.2\\_p2" in md


def test_markdown_shows_newlines_rather_than_breaking_the_table():
    md = render_markdown([{**RECORD, "iocs": {"URL Path": "/a\n| forged | row |"}}])
    assert "| forged |" not in md
    assert "/a\\\\n\\| forged \\| row \\|" in md


def test_csv_defuses_formulas():
    rows = [{
        "UA": '=HYPERLINK("https://evil.example","click")',
        "Plus": "+1+1", "Minus": "-2+3", "At": "@SUM(A1)",
        "Safe": "curl/8.0", "Count": -5,
    }]
    parsed = next(csv.DictReader(io.StringIO(render_csv(rows))))
    assert parsed["UA"].startswith("'=")
    assert parsed["Plus"] == "'+1+1"
    assert parsed["Minus"] == "'-2+3"
    assert parsed["At"] == "'@SUM(A1)"
    assert parsed["Safe"] == "curl/8.0"
    # Numbers are data, not text an attacker chose: left exactly as they are.
    assert parsed["Count"] == "-5"


def test_csv_escapes_control_characters():
    out = render_csv([{"UA": HOSTILE_UA}])
    assert "\x1b" not in out
