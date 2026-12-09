"""Assertions specific to the vendored real capture in tests/samples/real/.

Everything else in tests/samples/ was written by someone who knew what the
parser expected. This file was not: it is 2019 Suricata output from a honeypot,
and it is here to catch the assumptions that only real data violates. See
tests/samples/real/PROVENANCE.md for where it came from and under what licence.
"""
import collections
from pathlib import Path

import pytest

from snitch.extractors import get
from snitch.extractors.alert import extract
from snitch.formatter import flatten_record, render_csv, render_json, render_markdown
from snitch.loader import iter_events
from snitch.normalize import normalize
from snitch.summary import summarize
from snitch.timeutil import parse_timestamp

REAL = Path(__file__).parent / "samples" / "real" / "honeypot-2018-eve.ndjson"
EXPECTED_EVENTS = 285


@pytest.fixture(scope="module")
def events():
    return [normalize(raw) for raw in iter_events(str(REAL))]


@pytest.fixture(scope="module")
def alerts(events):
    return [n for n in events if n["event_type"] == "alert"]


# --- The file is intact -------------------------------------------------------

def test_provenance_is_recorded():
    """Vendored third-party data without attribution is a licensing problem."""
    provenance = REAL.parent / "PROVENANCE.md"
    assert provenance.is_file()
    text = provenance.read_text(encoding="utf-8")
    assert "MIT" in text
    assert "suricata-sample-data" in text


def test_every_line_loads(events):
    assert len(events) == EXPECTED_EVENTS


def test_carries_several_event_types(events):
    """A single-type fixture would not exercise the dispatch at all."""
    counts = collections.Counter(n["event_type"] for n in events)
    assert counts["alert"] == 254
    assert set(counts) >= {"alert", "dns", "ssh", "fileinfo", "http"}


# --- The shapes no other fixture has ------------------------------------------

def test_no_event_has_a_community_id(events):
    """The field postdates this capture, so nothing may depend on it existing."""
    assert all(n["community_id"] is None for n in events)


def test_alerts_carry_no_rule_metadata(alerts):
    """Real ET output from 2019 has no MITRE, CVE or KEV tagging."""
    for field in ("alert_cve", "alert_mitre_tactic_id", "alert_mitre_technique_id",
                  "alert_tag", "alert_confidence", "alert_signature_severity"):
        assert all(n[field] is None for n in alerts), field


def test_sparse_alerts_still_produce_clean_output(alerts):
    """Every enrichment field is absent, so this is the empty-metadata path."""
    for norm in alerts:
        result = extract(norm)
        assert result["key_details"]["Alert Signature"]
        assert result["key_details"]["CVE"] is None
        assert result["key_details"]["Known Exploited"] is None
        # No blanks may leak into the indicator block.
        assert all(v is not None for v in result["iocs"].values())


def test_naive_timestamps_parse(events):
    """These have no zone offset, unlike EVE's usual %z form."""
    stamps = [n["timestamp"] for n in events]
    assert all("+" not in s for s in stamps)
    assert all(parse_timestamp(s) is not None for s in stamps)


def test_ssh_in_a_real_capture_names_the_scanners_tools(events):
    """Real Nmap banners, and no HASSH: the capture predates it."""
    results = [get("ssh")(n) for n in events if n["event_type"] == "ssh"]
    assert results

    tools = {r["iocs"].get("Client Software") for r in results}
    assert {"Nmap-SSH2-Hostkey", "libssh2_1.7.0"} <= tools
    # The honeypot is public too, so direction falls back to the source, which
    # on a scan is the scanner.
    assert all(r["iocs"]["Suspicious IP"] != "138.68.3.71" for r in results)
    assert all("HASSH" not in r["iocs"] for r in results)
    assert any(r["key_details"]["SSH-1 Offered"] == "Yes (client 1.5)" for r in results)


def test_dns_events_in_a_real_capture_normalize(events):
    dns = [n for n in events if n["event_type"] == "dns"]
    assert dns
    assert any(n["dns_query_name"] for n in dns)


# --- It survives the whole pipeline -------------------------------------------

def test_renders_in_every_format(alerts):
    records = [
        {"event_type": n["event_type"], "timestamp": n["timestamp"], **extract(n)}
        for n in alerts
    ]
    render_json(records)
    render_markdown(records).encode("ascii")
    render_csv([flatten_record(r) for r in records])


def test_summary_collapses_repeat_offenders(alerts):
    """Grouping is per source, so a blocklist hit from 121 different addresses
    stays 121 rows while one host sweeping the same port collapses to one."""
    rows = summarize(alerts)
    assert sum(r["Count"] for r in rows) == len(alerts)
    assert len(rows) < len(alerts)

    top = rows[0]
    assert top["Count"] == 8
    assert top["Source IP"] == "8.42.77.171"
    assert "ET SCAN Suspicious inbound" in top["Signature"]
    assert top["First Seen"] < top["Last Seen"]


def test_summary_does_not_merge_distinct_sources(alerts):
    """The Dshield rule fires most often but from many addresses, and merging
    those would hide how broad the scanning was."""
    rows = summarize(alerts)
    dshield = [r for r in rows if r["Signature"].startswith("ET DROP Dshield")]
    assert sum(r["Count"] for r in dshield) == 102
    assert len({r["Source IP"] for r in dshield}) > 50


def test_direction_is_inferred_without_a_direction_field(alerts):
    """Nothing in this capture records direction; RFC1918 inference has to do it.

    The honeypot's own addresses are public too, so most events cannot be
    resolved either way - what matters is that the ones which can, are.
    """
    assert all(n["flow_direction"] is None for n in alerts)
    directions = {extract(n)["key_details"]["Network Direction"] for n in alerts}
    assert directions == {"External"}, "both peers are public, so the flow never crossed an edge"
