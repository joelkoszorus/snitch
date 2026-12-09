"""Regression net over the synthesized native-EVE fixtures in tests/samples/eve/.

These are the only committed fixtures that are native NDJSON rather than
Elasticsearch exports, and the only ones carrying non-alert event types, so
they guard both the loader's streaming path and every extractor beyond alert.
"""
from pathlib import Path

import pytest

from snitch.extractors import EVENT_TYPES, get
from snitch.formatter import (
    flatten_record, render_csv, render_json, render_markdown, render_text,
)
from snitch.loader import iter_events
from snitch.normalize import normalize
from snitch.summary import COLUMNS, summarize
from snitch.timeutil import parse_timestamp

EVE_DIR = Path(__file__).parent / "samples" / "eve"
EVE_SAMPLES = sorted(EVE_DIR.glob("*.ndjson"))

# Which file is the reference case for each event type.
BY_TYPE = {
    "dns":      "dns_dga.ndjson",
    "http":     "http_webshell.ndjson",
    "tls":      "tls_beacon.ndjson",
    "flow":     "flow_exfil.ndjson",
    "fileinfo": "fileinfo_dropper.ndjson",
    "anomaly":  "anomaly_decode.ndjson",
    "ssh":      "ssh_bruteforce.ndjson",
}


def events(name):
    return [normalize(raw) for raw in iter_events(str(EVE_DIR / name))]


def of_type(name, event_type):
    return [n for n in events(name) if n["event_type"] == event_type]


# --- Corpus-level guarantees --------------------------------------------------

def test_eve_directory_is_populated():
    assert EVE_SAMPLES, "no native-EVE fixtures found"


def test_every_extractor_type_has_a_fixture():
    """A registered --type with no sample data is an untested code path."""
    covered = set(BY_TYPE) | {"alert"}
    assert covered == set(EVENT_TYPES)


@pytest.mark.parametrize("path", EVE_SAMPLES, ids=lambda p: p.name)
def test_fixture_is_ndjson_not_an_array(path):
    """These exist to exercise the streaming loader, which a JSON array bypasses."""
    assert path.read_text(encoding="utf-8").lstrip()[0] == "{"


@pytest.mark.parametrize("path", EVE_SAMPLES, ids=lambda p: p.name)
def test_every_event_extracts_and_renders(path):
    normalized = [normalize(raw) for raw in iter_events(str(path))]
    assert normalized

    for norm in normalized:
        extract = get(norm["event_type"])
        if extract is None:
            continue  # e.g. stats, which has no extractor by design
        result = extract(norm)
        assert set(result) == {"key_details", "iocs"}
        # iocs omits missing fields entirely; key_details keeps None placeholders.
        assert all(v is not None for v in result["iocs"].values())

        record = {"event_type": norm["event_type"], "timestamp": norm["timestamp"], **result}
        render_json([record])
        render_markdown([record]).encode("ascii")
        render_csv([flatten_record(record)])
        render_text(1, norm["event_type"], norm["timestamp"],
                    result["key_details"], result["iocs"], color=False)


@pytest.mark.parametrize("path", EVE_SAMPLES, ids=lambda p: p.name)
def test_every_timestamp_is_real(path):
    """A fixture with an unparseable timestamp silently defeats --since.

    Caught a hand-rolled "2026-03-11T014:05:35" hour that rendered fine and
    filtered to nothing.
    """
    for norm in (normalize(raw) for raw in iter_events(str(path))):
        assert norm["timestamp"], "every synthesized event is timestamped"
        assert parse_timestamp(norm["timestamp"]) is not None, norm["timestamp"]


@pytest.mark.parametrize("path", EVE_SAMPLES, ids=lambda p: p.name)
def test_since_matches_the_whole_fixture(path):
    """The corollary: every event must survive a cutoff before the capture."""
    cutoff = parse_timestamp("2026-01-01")
    stamps = [parse_timestamp(normalize(raw)["timestamp"]) for raw in iter_events(str(path))]
    assert stamps
    assert all(s > cutoff for s in stamps)


# --- dns ----------------------------------------------------------------------

def test_dns_query_name_is_populated():
    """Regression: _get could not index lists, so this was always None."""
    names = [n["dns_query_name"] for n in of_type(BY_TYPE["dns"], "dns")]
    assert all(names), "every dns fixture event names a query"


def test_dns_reaches_all_three_query_shapes():
    """queries[], the legacy top-level rrname, and (via mixed) query[]."""
    names = {n["dns_query_name"] for n in of_type(BY_TYPE["dns"], "dns")}
    assert "kqjfhslwmxbvzt.example" in names   # dns.queries[]
    assert "legacy.corp.example" in names      # dns.rrname


def test_alert_reads_dns_query_list():
    """An alert embeds dns.query[], the list-indexed path that used to fail."""
    alerts = of_type("mixed_session.ndjson", "alert")
    with_dns = [a for a in alerts if a["dns_query_name"]]
    assert with_dns, "the mixed fixture carries a DNS alert"
    assert with_dns[0]["dns_query_name"] == "kqjfhslwmxbvzt.example"
    # And it must reach the output, not just the normalized dict.
    assert get("alert")(with_dns[0])["iocs"]["Protocol String"] == "kqjfhslwmxbvzt.example"


def test_dns_nxdomain_burst_is_flagged():
    details = [get("dns")(n)["key_details"] for n in of_type(BY_TYPE["dns"], "dns")]
    unresolved = [d for d in details if d["Unresolved"]]
    assert len(unresolved) >= 8, "the DGA burst should stand out"
    assert all(d["Response Code"] == "NXDOMAIN" for d in unresolved)


def test_dns_answers_become_a_resolved_address():
    iocs = [get("dns")(n)["iocs"] for n in of_type(BY_TYPE["dns"], "dns")]
    resolved = [i["Resolved Address"] for i in iocs if "Resolved Address" in i]
    assert "104.18.32.44" in resolved


# --- The resolver is not an indicator -----------------------------------------

def test_dns_never_puts_the_resolver_in_the_iocs():
    """Acting on the resolver would break name resolution for the estate and
    leave the infected host running."""
    for norm in of_type(BY_TYPE["dns"], "dns"):
        resolver = norm["dest_ip"]
        assert norm["dest_port"] == 53, "fixture sanity"
        assert resolver not in get("dns")(norm)["iocs"].values()


def test_dns_names_both_roles():
    norm = of_type(BY_TYPE["dns"], "dns")[0]
    details = get("dns")(norm)["key_details"]
    assert details["Querying Host"] == "10.20.5.31"
    assert details["DNS Server"] == "91.219.236.53"


def test_dns_iocs_point_at_the_host_that_asked():
    result = get("dns")(of_type(BY_TYPE["dns"], "dns")[0])
    assert result["iocs"]["Querying Host"] == "10.20.5.31"
    assert result["iocs"]["Domain"] == "kqjfhslwmxbvzt.example"
    assert "Suspicious IP" not in result["iocs"]


def test_dga_alert_flags_the_infected_host_not_the_resolver():
    """The damaging case: an analyst copying these IOCs must not blocklist
    their own resolver while the infected machine goes unnoticed."""
    alerts = [a for a in of_type("mixed_session.ndjson", "alert")
              if a["dns_query_name"]]
    assert alerts
    iocs = get("alert")(alerts[0])["iocs"]
    assert iocs["Suspicious IP"] == "10.20.5.31"
    assert iocs["Protocol String"] == "kqjfhslwmxbvzt.example"


def test_non_dns_alerts_keep_their_external_peer():
    """The adjustment must not leak into anything that is not a DNS lookup."""
    alerts = [a for a in of_type("mixed_session.ndjson", "alert")
              if not a["dns_query_name"]]
    assert alerts
    assert get("alert")(alerts[0])["iocs"]["Suspicious IP"] == "194.165.16.78"


# --- http ---------------------------------------------------------------------

def test_http_surfaces_request_line_and_status():
    details = [get("http")(n)["key_details"] for n in of_type(BY_TYPE["http"], "http")]
    assert any(d["URL Path"] == "/wp-content/uploads/shell.php" for d in details)
    assert any(d["Method"] == "POST" for d in details)
    assert any(d["Status"] == 404 for d in details)


def test_http_marks_which_probes_were_served():
    details = [get("http")(n)["key_details"] for n in of_type(BY_TYPE["http"], "http")]
    served = [d for d in details if d["Request Served"] == "Yes (2xx)"]
    blocked = [d for d in details if d["Status"] in (403, 404)]
    assert served and blocked
    assert all(d["Request Served"] is None for d in blocked)


def test_http_sparse_event_yields_no_none_iocs():
    """The minimal HTTP event must not emit blank indicator rows."""
    sparse = [n for n in of_type(BY_TYPE["http"], "http") if n["http_user_agent"] is None]
    assert sparse
    assert all(v is not None for v in get("http")(sparse[0])["iocs"].values())


# --- tls ----------------------------------------------------------------------

def test_tls_exposes_ja3_which_alerts_drop():
    iocs = [get("tls")(n)["iocs"] for n in of_type(BY_TYPE["tls"], "tls")]
    hashes = {i["JA3 Hash"] for i in iocs if "JA3 Hash" in i}
    assert "72a589da586844d7f0818ce684948eea" in hashes
    assert any("JA3S Hash" in i for i in iocs)


def test_tls_direction_puts_the_external_peer_in_the_iocs():
    """Outbound beacon: the indicator is the destination, not the victim host."""
    beacons = [n for n in of_type(BY_TYPE["tls"], "tls")
               if n["tls_sni"] == "cdn-update.evil.invalid"]
    assert beacons
    result = get("tls")(beacons[0])
    assert result["key_details"]["Network Direction"] == "Outbound -> Client"
    assert result["iocs"]["Suspicious IP"] == "185.220.101.47"


# --- flow ---------------------------------------------------------------------

def test_flow_flags_lopsided_egress():
    details = [get("flow")(n)["key_details"] for n in of_type(BY_TYPE["flow"], "flow")]
    flagged = [d for d in details if d["Egress Ratio"]]
    assert len(flagged) == 1, "only the bulk-egress flow should be called out"
    assert "outbound" in flagged[0]["Egress Ratio"]
    assert flagged[0]["Total Bytes"] == 742_318_912 + 18_240


def test_flow_small_asymmetric_sessions_are_not_flagged():
    """A tiny request/response pair is lopsided too, and entirely normal."""
    small = [n for n in of_type(BY_TYPE["flow"], "flow")
             if (n["flow_bytes_toserver"] or 0) < 1_000_000]
    assert small
    assert all(get("flow")(n)["key_details"]["Egress Ratio"] is None for n in small)


# --- fileinfo -----------------------------------------------------------------

def test_fileinfo_yields_hashes_as_iocs():
    iocs = [get("fileinfo")(n)["iocs"] for n in of_type(BY_TYPE["fileinfo"], "fileinfo")]
    assert any("SHA256" in i for i in iocs)
    assert any("MD5" in i for i in iocs)


def test_fileinfo_truncated_transfer_has_no_hash_rows():
    truncated = [n for n in of_type(BY_TYPE["fileinfo"], "fileinfo")
                 if n["fileinfo_state"] == "TRUNCATED"]
    assert truncated
    result = get("fileinfo")(truncated[0])
    assert "SHA256" not in result["iocs"]
    assert result["key_details"]["Stored"] == "No"


# --- anomaly ------------------------------------------------------------------

def test_anomaly_explains_the_engine_event():
    details = [get("anomaly")(n)["key_details"]
               for n in of_type(BY_TYPE["anomaly"], "anomaly")]
    assert any(d["Meaning"] for d in details)
    assert any(d["Parser Layer"] == "proto_parser" for d in details)


def test_unknown_anomaly_type_has_no_invented_meaning():
    unknown = [n for n in of_type(BY_TYPE["anomaly"], "anomaly")
               if n["anomaly_type"] == "unknown"]
    assert unknown
    assert get("anomaly")(unknown[0])["key_details"]["Meaning"] is None


# --- ssh ----------------------------------------------------------------------

def _ssh(predicate):
    matches = [n for n in of_type(BY_TYPE["ssh"], "ssh") if predicate(n)]
    assert matches
    return [get("ssh")(n) for n in matches]


def test_ssh_brute_force_names_the_client_tool():
    """Inbound: the attacker is the client, so its banner and HASSH are the IOCs."""
    for result in _ssh(lambda n: n["ssh_client_software"] == "libssh_0.9.6"
                       and n["ssh_client_hassh"]):
        iocs = result["iocs"]
        assert iocs["Suspicious IP"] == "45.155.205.233"
        assert iocs["Client Software"] == "libssh_0.9.6"
        assert iocs["HASSH"] == result["key_details"]["HASSH"]
        # The victim's own sshd banner is not an indicator.
        assert "Server Software" not in iocs
        assert "HASSH Server" not in iocs


def test_ssh_reverse_tunnel_names_the_attackers_server():
    """Outbound: the internal host's stock OpenSSH is not the indicator; the
    server it reached is."""
    [result] = _ssh(lambda n: n["dest_ip"] == "185.220.101.47")
    iocs = result["iocs"]
    assert result["key_details"]["Network Direction"] == "Outbound -> Client"
    assert iocs["Suspicious IP"] == "185.220.101.47"
    assert iocs["Server Software"] == "dropbear_2020.81"
    assert "HASSH Server" in iocs
    assert "Client Software" not in iocs
    assert "HASSH" not in iocs


def test_ssh1_is_flagged_on_whichever_side_offers_it():
    [probe] = _ssh(lambda n: n["ssh_client_proto"] == "1.5")
    assert probe["key_details"]["SSH-1 Offered"] == "Yes (client 1.5)"
    # SSH-1 has no KEXINIT, so a probe for it has no HASSH to report.
    assert "HASSH" not in probe["iocs"]

    [legacy] = _ssh(lambda n: n["ssh_server_proto"] == "1.99")
    assert legacy["key_details"]["SSH-1 Offered"] == "Yes (server 1.99)"


def test_ssh2_only_sessions_are_not_flagged():
    modern = _ssh(lambda n: n["ssh_client_proto"] == "2.0"
                  and n["ssh_server_proto"] in ("2.0", None))
    assert all(r["key_details"]["SSH-1 Offered"] is None for r in modern)


def test_ssh_sparse_event_yields_no_none_iocs():
    """No HASSH (an older sensor) and no server banner (a cut-off handshake)."""
    [result] = _ssh(lambda n: n["ssh_server_software"] is None)
    assert result["key_details"]["Server Software"] is None
    assert result["key_details"]["HASSH"] is None
    assert "HASSH" not in result["iocs"]
    assert all(v is not None for v in result["iocs"].values())


def test_summary_collapses_an_ssh_brute_force_to_a_row_per_tool():
    rows = summarize(of_type(BY_TYPE["ssh"], "ssh"))
    by_label = {(r["Signature"], r["Source IP"]): r["Count"] for r in rows}
    assert by_label[("ssh: libssh_0.9.6", "45.155.205.233")] == 4
    assert by_label[("ssh: Nmap-SSH1-Hostkey", "45.155.205.233")] == 1


# --- mixed / summary ----------------------------------------------------------

def test_mixed_fixture_covers_every_registered_type():
    seen = {n["event_type"] for n in events("mixed_session.ndjson")}
    assert set(EVENT_TYPES) <= seen


def test_types_without_an_extractor_are_passed_over():
    """A live log carries stats and other types snitch does not extract."""
    unhandled = [n for n in events("mixed_session.ndjson") if get(n["event_type"]) is None]
    assert [n["event_type"] for n in unhandled] == ["stats"]


def test_summary_groups_non_alert_events_individually():
    """Without a type-aware label, every DNS row would collapse into one."""
    rows = summarize(of_type(BY_TYPE["dns"], "dns"))
    assert len(rows) > 1
    assert set(COLUMNS) <= set(rows[0])
    assert all(r["Signature"].startswith("dns: ") for r in rows)


def test_summary_still_prefers_a_real_signature():
    rows = summarize(of_type("mixed_session.ndjson", "alert"))
    assert any(r["Signature"].startswith("ET ") for r in rows)
