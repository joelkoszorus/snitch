"""End-to-end regression net over the alert corpus in tests/samples/.

Covers the genuine Kibana exports in kibana/, the real capture slice in
real/, which exercise shapes that hand-built fixtures do not, and the ECS
documents in ecs/ (UniFi alerts through Filebeat and Kibana). The point is that
every one of them survives the full load -> normalize -> extract -> render
pipeline without raising.

malformed/ is excluded on purpose: those files exist to be rejected gracefully
and have their own targeted tests in test_malformed.py. eve/ holds non-alert
event types, which test_eve_samples.py covers.
"""
from pathlib import Path

import pytest

from snitch.extractors.alert import extract
from snitch.formatter import (
    flatten_record, render_csv, render_json, render_markdown, render_text,
)
from snitch.loader import iter_events
from snitch.normalize import normalize
from snitch.summary import COLUMNS, summarize

SAMPLE_DIR = Path(__file__).parent / "samples"
ALERT_DIRS = ("kibana", "real", "ecs")


def collect(*subdirs, suffixes=(".json", ".ndjson")):
    """Return every sample file under *subdirs*, sorted for stable test ids."""
    found = []
    for name in subdirs:
        directory = SAMPLE_DIR / name
        if not directory.is_dir():
            continue
        found.extend(p for p in directory.rglob("*") if p.suffix in suffixes)
    return sorted(found)


def sample_id(path):
    """Test id that stays unambiguous once names repeat across subdirectories."""
    return f"{path.parent.name}/{path.name}"


SAMPLES = collect(*ALERT_DIRS)
KIBANA_SAMPLES = collect("kibana")


def _events(path):
    """The alert events in *path*.

    Real captures are mixed: the honeypot file also carries dns, ssh, http and
    fileinfo records. This module is the alert regression net, so it reads the
    alerts and leaves the other types to test_eve_samples.py.
    """
    return [
        norm for norm in (normalize(raw) for raw in iter_events(str(path)))
        if norm["event_type"] == "alert"
    ]


def test_sample_directory_is_populated():
    assert SAMPLES, "no sample files found - the regression net would be vacuous"


def test_kibana_exports_survived_the_reorganisation():
    """The ES-hit exports are the only fixtures for that loader path."""
    assert len(KIBANA_SAMPLES) >= 12


@pytest.mark.parametrize("path", SAMPLES, ids=sample_id)
def test_sample_loads_and_extracts(path):
    events = _events(path)
    assert events, f"{path.name} produced no events"
    for norm in events:
        assert norm["event_type"] == "alert"
        result = extract(norm)
        assert set(result) == {"key_details", "iocs"}
        # iocs omits missing fields entirely; key_details keeps None placeholders.
        assert all(v is not None for v in result["iocs"].values())


@pytest.mark.parametrize("path", SAMPLES, ids=sample_id)
def test_sample_renders_in_every_format(path):
    records = [
        {"event_type": n.get("event_type"), "timestamp": n.get("timestamp"), **extract(n)}
        for n in _events(path)
    ]
    render_json(records)
    render_markdown(records).encode("ascii")
    render_csv([flatten_record(r) for r in records])
    for r in records:
        render_text(1, "alert", r["timestamp"], r["key_details"], r["iocs"], color=False)


@pytest.mark.parametrize("path", SAMPLES, ids=sample_id)
def test_sample_summarizes(path):
    rows = summarize(_events(path))
    assert rows
    assert sum(r["Count"] for r in rows) == len(_events(path))
    assert set(COLUMNS) <= set(rows[0])


# --- Enrichment actually reaches the output on real data ----------------------

def _all_events():
    for path in SAMPLES:
        yield from _events(path)


def _kibana_events():
    for path in KIBANA_SAMPLES:
        yield from _events(path)


def test_enrichment_present_across_corpus():
    """Guards against a normalize path silently breaking on real exports.

    The "every event has it" assertions are scoped to the Kibana exports: they
    all came off one modern sensor. Captures from older Suricata builds predate
    community_id, so requiring it corpus-wide would punish adding real data.
    """
    details = [extract(n)["key_details"] for n in _kibana_events()]
    iocs = [extract(n)["iocs"] for n in _kibana_events()]

    assert all(d["Signature ID"] for d in details), "signature_id is in every sample"
    assert all(i.get("Community ID") for i in iocs), "community_id is in every sample"

    details = [extract(n)["key_details"] for n in _all_events()]
    assert any(d["Known Exploited"] for d in details), "CISA_KEV appears in the corpus"
    assert any(d["MITRE Technique"] for d in details), "MITRE mapping appears in the corpus"
    assert any(d["CVE"] for d in details), "CVE metadata appears in the corpus"


def test_cve_is_hyphenated_not_underscored():
    """Suricata stores CVE_2021_41773; analysts need CVE-2021-41773."""
    cves = [d["CVE"] for d in (extract(n)["key_details"] for n in _all_events()) if d["CVE"]]
    assert cves
    assert all(c.startswith("CVE-") and "_" not in c for c in cves)


def test_mitre_technique_is_human_readable():
    values = [
        d["MITRE Technique"]
        for d in (extract(n)["key_details"] for n in _all_events())
        if d["MITRE Technique"]
    ]
    assert values
    assert all("_" not in v for v in values), "underscores should be spaces"
    assert any(v.endswith(")") for v in values), "technique ID should be appended"
