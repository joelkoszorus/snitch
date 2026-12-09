"""Alerts that arrive in Elastic Common Schema rather than as Suricata EVE.

A SIEM fed by a UniFi gateway holds its IDS alerts as CEF that Filebeat has
mapped onto ECS field names, and Kibana copies them again into security
alerts with its own literal dotted keys. None of it carries an EVE
event_type, so before this support snitch found "No matching events" in a
genuine alert. The fixtures in tests/samples/ecs/ are synthesized, modeled on
such a deployment's documents.
"""
import json
import sys
from pathlib import Path

import pytest

from snitch.cli import main
from snitch.extractors.alert import extract
from snitch.loader import _expand_dotted, _unwrap, iter_events
from snitch.normalize import normalize

ECS_DIR = Path(__file__).parent / "samples" / "ecs"
SECURITY_ALERT = ECS_DIR / "unifi_security_alert.json"
SEARCH_RESPONSE = ECS_DIR / "unifi_filebeat_search.json"


def alerts(path):
    return [n for n in (normalize(raw) for raw in iter_events(str(path)))
            if n["event_type"] == "alert"]


def by_sid(path, sid):
    [norm] = [n for n in alerts(path) if n["alert_signature_id"] == sid]
    return norm


def run_cli(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["snitch", *argv])
    code = 0
    try:
        main()
    except SystemExit as exc:
        code = exc.code or 0
    out, err = capsys.readouterr()
    return code, out, err


# --- A Kibana security alert, as Kibana's Inspect view shows it ---------------

def test_security_alert_is_an_alert():
    """The regression: this shape used to yield no events at all."""
    [norm] = alerts(SECURITY_ALERT)
    assert norm["alert_signature"] == "ET SCAN Potential SSH Scan OUTBOUND"


def test_security_alert_reports_when_the_event_happened_not_when_the_rule_ran():
    [norm] = alerts(SECURITY_ALERT)
    assert norm["timestamp"] == "2026-11-20T05:43:26.971Z"


def test_security_alert_key_details():
    [norm] = alerts(SECURITY_ALERT)
    details = extract(norm)["key_details"]
    assert details["Signature ID"] == 2003068          # an int, though CEF sent text
    assert details["Category"] == "Scanning Activity"
    assert details["Severity"] == 2                    # UniFi risk "medium"
    assert details["Action"] == "allowed"
    assert details["Network Direction"] == "Outbound"  # the gateway's word
    assert details["Protocol"] == "TCP"
    assert details["App Protocol"] == "ssh"
    assert details["Bytes To Server"] == 66
    assert details["Bytes To Client"] == 0


def test_outbound_scan_names_the_scanner():
    """Both ends are private, so the host doing the scanning is the one to look
    at, even though the gateway calls the traffic outgoing."""
    [norm] = alerts(SECURITY_ALERT)
    assert extract(norm)["iocs"]["Suspicious IP"] == "10.20.5.31"


def test_cef_severity_is_not_read_as_suricata_severity():
    """event.severity is 7 on CEF's 0-10 scale; it must not become severity 7."""
    raw = json.loads(SECURITY_ALERT.read_text(encoding="utf-8"))
    del raw["_source"]["cef"]["extensions"]["UNIFIrisk"]
    raw["fields"].pop("cef.extensions.UNIFIrisk")
    [event] = list(_unwrap(raw))
    assert normalize(event)["alert_severity"] is None


# --- A search response from the Filebeat indices --------------------------------

def test_search_response_yields_its_hits_and_skips_non_alerts():
    events = [normalize(raw) for raw in iter_events(str(SEARCH_RESPONSE))]
    assert len(events) == 3
    assert [n["event_type"] for n in events] == ["alert", "alert", None]


def test_blocked_inbound_alert():
    norm = by_sid(SEARCH_RESPONSE, 2402000)
    result = extract(norm)
    assert result["key_details"]["Severity"] == 1      # UniFi risk "high"
    assert result["key_details"]["Action"] == "blocked"
    assert result["key_details"]["Network Direction"] == "Inbound"
    assert result["iocs"]["Suspicious IP"] == "185.220.101.47"


def test_recognised_client_is_named_when_its_address_is_withheld():
    """UniFi sends a known client's name in place of its address."""
    norm = by_sid(SEARCH_RESPONSE, 2014169)
    result = extract(norm)
    assert norm["src_ip"] is None
    assert result["key_details"]["Source Host"] == "LAB-DESKTOP 0a:1b"
    assert result["iocs"]["Suspicious Host"] == "LAB-DESKTOP 0a:1b"
    assert "Suspicious IP" not in result["iocs"]


def test_cli_severity_filter_and_summary_over_ecs(monkeypatch, capsys):
    code, out, _ = run_cli(monkeypatch, capsys, str(ECS_DIR), "--severity", "1",
                           "--format", "json")
    assert code == 0
    assert [r["key_details"]["Signature ID"] for r in json.loads(out)] == [2402000]

    code, out, _ = run_cli(monkeypatch, capsys, str(ECS_DIR), "--summary", "--format", "json")
    rows = {row["Signature ID"]: row for row in json.loads(out)}
    assert set(rows) == {2003068, 2402000, 2014169}
    # With no address to group by, the host's name stands in for it.
    assert rows[2014169]["Source IP"] == "LAB-DESKTOP 0a:1b"


# --- The unwrapping rules ---------------------------------------------------------

def test_dotted_keys_fill_in_but_never_overwrite_nested_ones():
    expanded = _expand_dotted({
        "event": {"kind": "alert", "module": "cef"},
        "event.kind": "signal",               # loses: event.kind is already nested
        "event.dataset": "cef.log",           # fills in beside the nested keys
        "kibana.alert.original_time": "T",
        "source": "a scalar",
        "source.ip": "10.0.0.1",              # cannot nest under a scalar
        "list": [{"a.b": 1}],
    })
    assert expanded["event"] == {"kind": "alert", "module": "cef", "dataset": "cef.log"}
    assert expanded["kibana"]["alert"]["original_time"] == "T"
    assert expanded["source"] == "a scalar"
    assert expanded["list"] == [{"a": {"b": 1}}]


def test_eve_in_message_still_wins_over_source():
    """Filebeat's Suricata module keeps the untouched EVE line in message."""
    eve = {"event_type": "alert", "alert": {"signature": "ET FROM EVE"}}
    hit = {"_index": "filebeat-x", "_source": {"message": json.dumps(eve),
                                               "rule": {"name": "ET FROM ECS"}}}
    [event] = list(_unwrap(hit))
    assert normalize(event)["alert_signature"] == "ET FROM EVE"


def test_json_message_that_is_not_eve_does_not_hide_the_document():
    hit = {"_index": "filebeat-x", "_source": {
        "message": json.dumps({"level": "info", "msg": "an application log"}),
        "event": {"category": ["intrusion_detection"]},
        "rule": {"name": "ET FROM ECS"}}}
    [event] = list(_unwrap(hit))
    assert normalize(event)["alert_signature"] == "ET FROM ECS"


def test_kibana_alert_from_a_non_ids_rule_is_not_an_alert():
    """"Unknown client joined" is a Kibana alert, but no IDS signature fired."""
    hit = {"_index": ".internal.alerts-security.alerts-default-000001", "_source": {
        "event.kind": "signal", "kibana.alert.rule.name": "UniFi unknown client joined",
        "event": {"dataset": "unifi.dhcp", "category": ["network"]},
        "source": {"ip": "10.20.5.77"}}}
    [event] = list(_unwrap(hit))
    assert normalize(event)["event_type"] is None


# --- Field mapping ------------------------------------------------------------------

@pytest.mark.parametrize("risk, severity", [("high", 1), ("Medium", 2), ("low", 3),
                                            ("critical", None), (["high"], None), (None, None)])
def test_unifi_risk_maps_onto_suricata_severity(risk, severity):
    event = {"cef": {"extensions": {"UNIFIipsSignature": "ET X", "UNIFIrisk": risk}}}
    assert normalize(event)["alert_severity"] == severity


def test_native_severity_wins_over_risk():
    event = {"event_type": "alert", "alert": {"severity": 3},
             "unifi": {"ips": {"risk": "high"}}}
    assert normalize(event)["alert_severity"] == 3


@pytest.mark.parametrize("reported, label", [("inbound", "Inbound"), ("outgoing", "Outbound"),
                                             ("INTERNAL", "Internal"), ("ingress", "Inbound")])
def test_sensor_direction_labels(reported, label):
    """ECS ingress/egress are interface-relative, so the ranges decide then."""
    event = {"event_type": "alert", "src_ip": "185.220.101.47", "dest_ip": "10.0.0.5",
             "network": {"direction": reported}, "alert": {"signature": "ET X"}}
    assert extract(normalize(event))["key_details"]["Network Direction"] == label


def test_suricata_ips_action_is_shown_too():
    """EVE has always carried alert.action; inline Suricata sets it to blocked."""
    event = {"event_type": "alert", "alert": {"signature": "ET X", "action": "blocked"}}
    assert extract(normalize(event))["key_details"]["Action"] == "blocked"
