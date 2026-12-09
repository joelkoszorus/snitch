"""Tests for the alert extractor."""
from snitch.normalize import normalize
from snitch.extractors.alert import extract


# --- Fixtures ----------------------------------------------------------------

FULL_ALERT = {
    "event_type": "alert",
    "timestamp": "2024-01-15T10:23:45.123456+0000",
    "src_ip": "45.155.205.42",
    "src_port": 54321,
    "dest_ip": "10.0.0.5",
    "dest_port": 80,
    "proto": "TCP",
    "flow": {"direction": "to_server"},
    "alert": {
        "signature": "ET MALWARE Suspicious User-Agent",
        "category": "A Network Trojan was detected",
        "severity": 1,
    },
    "http": {
        "hostname": "malicious.example.com",
        "url": "/payload/download",
        "http_method": "GET",
        "http_user_agent": "curl/7.68.0",
    },
    "src_ip_info": {"country_code": "RU", "city": "Moscow"},
}

MINIMAL_ALERT = {
    "event_type": "alert",
    "timestamp": "2024-01-15T10:23:45.123456+0000",
    "src_ip": "45.155.205.1",
    "dest_ip": "192.168.1.10",
    "dest_port": 443,
    "proto": "TCP",
    "alert": {"signature": "ET SCAN Nmap"},
}

TLS_ALERT = {
    "event_type": "alert",
    "timestamp": "2024-01-15T11:00:00+0000",
    "src_ip": "10.0.0.2",
    "src_port": 49200,
    "dest_ip": "185.220.101.1",
    "dest_port": 443,
    "proto": "TCP",
    "flow": {"direction": "to_client"},
    "alert": {"signature": "ET TLS Suspicious SNI"},
    "tls": {"sni": "evil-c2.example.net"},
    "dest_ip_info": {"country_code": "NL", "city": "Amsterdam"},
}


# --- Key Details tests -------------------------------------------------------

def test_full_alert_key_details():
    result = extract(normalize(FULL_ALERT))
    kd = result["key_details"]

    assert kd["Alert Signature"] == "ET MALWARE Suspicious User-Agent"
    assert kd["Category"] == "A Network Trojan was detected"
    assert kd["Severity"] == 1
    assert kd["Source IP"] == "45.155.205.42"
    assert kd["Source Port"] == 54321
    assert kd["Destination IP"] == "10.0.0.5"
    assert kd["Destination Port"] == 80
    assert kd["Protocol"] == "TCP"
    assert kd["Network Direction"] == "Inbound"
    assert kd["Time Observed"] == "2024-01-15T10:23:45.123456+0000"


def test_minimal_alert_missing_fields_are_none():
    result = extract(normalize(MINIMAL_ALERT))
    kd = result["key_details"]

    assert kd["Alert Signature"] == "ET SCAN Nmap"
    assert kd["Source Port"] is None
    assert kd["Packet Direction"] is None
    # Not missing: it comes from the address ranges, which are both present.
    assert kd["Network Direction"] == "Inbound"
    assert kd["Category"] is None


# --- IOC tests ---------------------------------------------------------------

def test_inbound_ioc_ip_is_source():
    """For to_server traffic the attacker is the source."""
    result = extract(normalize(FULL_ALERT))
    assert result["iocs"]["Suspicious IP"] == "45.155.205.42"


def test_outbound_ioc_ip_is_dest():
    """For to_client traffic the external host (dest) is the IOC."""
    result = extract(normalize(TLS_ALERT))
    assert result["iocs"]["Suspicious IP"] == "185.220.101.1"


def test_ioc_geoip_follows_direction():
    result = extract(normalize(FULL_ALERT))
    assert result["iocs"]["GeoIP Country"] == "RU"
    assert result["iocs"]["GeoIP City"] == "Moscow"


def test_outbound_ioc_geoip_from_dest():
    result = extract(normalize(TLS_ALERT))
    assert result["iocs"]["GeoIP Country"] == "NL"
    assert result["iocs"]["GeoIP City"] == "Amsterdam"


def test_tls_sni_used_as_protocol_string():
    result = extract(normalize(TLS_ALERT))
    assert result["iocs"]["Protocol String"] == "evil-c2.example.net"


def test_http_fields_in_iocs():
    result = extract(normalize(FULL_ALERT))
    assert result["iocs"]["URL Path"] == "/payload/download"
    assert result["iocs"]["User-Agent"] == "curl/7.68.0"


def test_missing_ioc_fields_excluded():
    """Fields absent from the event must not appear in iocs at all."""
    result = extract(normalize(MINIMAL_ALERT))
    assert "URL Path" not in result["iocs"]
    assert "User-Agent" not in result["iocs"]
    assert "GeoIP Country" not in result["iocs"]
    assert "GeoIP City" not in result["iocs"]


def test_no_direction_falls_back_to_src_ip():
    result = extract(normalize(MINIMAL_ALERT))
    assert result["iocs"]["Suspicious IP"] == "45.155.205.1"


# --- Protocol string priority ------------------------------------------------

def test_hostname_used_when_no_sni_or_dns():
    result = extract(normalize(FULL_ALERT))
    # FULL_ALERT has http.hostname but no tls.sni or dns — hostname should win
    assert result["iocs"]["Protocol String"] == "malicious.example.com"


# --- Enrichment: rule metadata ------------------------------------------------

ENRICHED_ALERT = {
    "event_type": "alert",
    "timestamp": "2026-03-10T04:07:43.014112+0000",
    "src_ip": "45.155.205.42",
    "dest_ip": "10.0.0.5",
    "proto": "TCP",
    "app_proto": "http",
    "community_id": "1:LFC0bubXGpyYMMoe/rlRznSwOZI=",
    "flow": {"bytes_toserver": 1200, "bytes_toclient": 1102},
    "alert": {
        "signature": "ET EXPLOIT Something",
        "severity": 1,
        "signature_id": 2034125,
        "metadata": {
            "cve": ["CVE_2021_41773"],
            "mitre_tactic_id": ["TA0007"],
            "mitre_tactic_name": ["Discovery"],
            "mitre_technique_id": ["T1083"],
            "mitre_technique_name": ["File_And_Directory_Discovery"],
            "signature_severity": ["Major"],
            "confidence": ["High"],
            "attack_target": ["Web_Server"],
            "tag": ["Description_Generated_By_Proofpoint_Nexus", "CISA_KEV"],
        },
    },
}


def test_signature_id_and_community_id():
    result = extract(normalize(ENRICHED_ALERT))
    assert result["key_details"]["Signature ID"] == 2034125
    assert result["iocs"]["Community ID"] == "1:LFC0bubXGpyYMMoe/rlRznSwOZI="


def test_cve_underscores_become_hyphens():
    assert extract(normalize(ENRICHED_ALERT))["key_details"]["CVE"] == "CVE-2021-41773"


def test_mitre_pairs_name_with_id():
    kd = extract(normalize(ENRICHED_ALERT))["key_details"]
    assert kd["MITRE Tactic"] == "Discovery (TA0007)"
    assert kd["MITRE Technique"] == "File And Directory Discovery (T1083)"


def test_rule_severity_and_confidence_flattened():
    kd = extract(normalize(ENRICHED_ALERT))["key_details"]
    assert kd["Rule Severity"] == "Major"
    assert kd["Confidence"] == "High"
    assert kd["Attack Target"] == "Web Server"


def test_kev_detected_from_tag_list():
    assert extract(normalize(ENRICHED_ALERT))["key_details"]["Known Exploited"] == "Yes (CISA KEV)"


def test_kev_absent_when_not_tagged():
    event = {"event_type": "alert", "alert": {"signature": "x", "metadata": {"tag": ["Exploit"]}}}
    assert extract(normalize(event))["key_details"]["Known Exploited"] is None


def test_flow_bytes_and_app_proto():
    kd = extract(normalize(ENRICHED_ALERT))["key_details"]
    assert kd["App Protocol"] == "http"
    assert kd["Bytes To Server"] == 1200
    assert kd["Bytes To Client"] == 1102


def test_multi_valued_metadata_is_joined():
    event = {"event_type": "alert",
             "alert": {"signature": "x", "metadata": {"cve": ["CVE_2021_1", "CVE_2021_2"]}}}
    assert extract(normalize(event))["key_details"]["CVE"] == "CVE-2021-1, CVE-2021-2"


def test_scalar_metadata_from_elasticsearch_is_accepted():
    """An ES export may collapse a one-element list to a bare string."""
    event = {"event_type": "alert", "_es_fields": {"alert.metadata.cve": "CVE_2019_0708"}}
    assert extract(normalize(event))["key_details"]["CVE"] == "CVE-2019-0708"


def test_mitre_id_alone_still_renders():
    event = {"event_type": "alert",
             "alert": {"signature": "x", "metadata": {"mitre_tactic_id": ["TA0007"]}}}
    assert extract(normalize(event))["key_details"]["MITRE Tactic"] == "TA0007"


def test_enrichment_absent_leaves_none():
    kd = extract(normalize(MINIMAL_ALERT))["key_details"]
    for field in ("Signature ID", "CVE", "MITRE Tactic", "Rule Severity",
                  "Confidence", "Known Exploited", "App Protocol", "Bytes To Server"):
        assert kd[field] is None, field
    assert "Community ID" not in extract(normalize(MINIMAL_ALERT))["iocs"]


# --- Which peer is the indicator ------------------------------------------------
# Suricata's direction is the triggering packet's direction within its flow,
# not whether the traffic crossed the network edge inbound or outbound.

INTERNAL, EXTERNAL = "10.20.5.31", "185.220.101.47"


def _alert(src, dest, direction=None, **extra):
    event = {"event_type": "alert", "src_ip": src, "dest_ip": dest,
             "alert": {"signature": "ET TEST"}, **extra}
    if direction:
        event["direction"] = direction
    result = extract(normalize(event))
    return result["key_details"]["Network Direction"], result["iocs"].get("Suspicious IP")


def test_outbound_beacon_names_the_c2_server_not_the_victim():
    """The regression: a to_server C2 beacon used to be "Inbound" and name the
    infected internal host as the Suspicious IP."""
    assert _alert(INTERNAL, EXTERNAL, "to_server") == ("Outbound", EXTERNAL)


def test_c2_response_names_the_c2_server():
    """to_client from the C2 server back to its implant: the source is the server."""
    assert _alert(EXTERNAL, INTERNAL, "to_client") == ("Outbound", EXTERNAL)


def test_inbound_probe_names_the_scanner():
    assert _alert(EXTERNAL, INTERNAL, "to_server") == ("Inbound", EXTERNAL)


def test_inbound_response_alert_names_the_attacker():
    """to_client from the internal server back to the external attacker."""
    assert _alert(INTERNAL, EXTERNAL, "to_client") == ("Inbound", EXTERNAL)


def test_without_direction_the_ranges_still_decide():
    assert _alert(INTERNAL, EXTERNAL) == ("Outbound", EXTERNAL)
    assert _alert(EXTERNAL, INTERNAL) == ("Inbound", EXTERNAL)


def test_ambiguous_ranges_fall_back_to_the_flow_client():
    """Both public or both private: the client started it, so it is the indicator."""
    assert _alert("8.42.77.171", "138.68.3.71") == ("External", "8.42.77.171")
    assert _alert("8.42.77.171", "138.68.3.71", "to_client") == ("External", "138.68.3.71")
    assert _alert("10.0.0.7", "10.0.0.9", "to_server") == ("Internal", "10.0.0.7")


def test_suricata7_flow_src_ip_names_the_client():
    """flow.src_ip is authoritative even when the packet direction disagrees."""
    flow = {"flow": {"src_ip": "8.42.77.171", "dest_ip": "138.68.3.71"}}
    assert _alert("138.68.3.71", "8.42.77.171", "to_server", **flow)[1] == "8.42.77.171"


def test_geoip_belongs_to_the_suspicious_ip():
    """Never another peer's country next to the indicator."""
    event = {"event_type": "alert", "src_ip": INTERNAL, "dest_ip": EXTERNAL,
             "direction": "to_server", "alert": {"signature": "ET TEST"},
             "src_ip_info": {"country_code": "US"}, "dest_ip_info": {"country_code": "NL"}}
    iocs = extract(normalize(event))["iocs"]
    assert iocs["Suspicious IP"] == EXTERNAL
    assert iocs["GeoIP Country"] == "NL"


def test_missing_or_unreadable_address_has_no_network_direction():
    assert _alert(None, EXTERNAL)[0] is None
    assert _alert("not-an-ip", INTERNAL, "to_server")[0] is None


def test_carrier_grade_nat_is_internal():
    """100.64.0.0/10: an ISP's NAT side, and all of Tailscale's addresses."""
    tailscale = "100.101.102.103"
    assert _alert(tailscale, EXTERNAL, "to_server") == ("Outbound", EXTERNAL)
    assert _alert(EXTERNAL, tailscale, "to_server") == ("Inbound", EXTERNAL)
    # The range ends at 100.127.255.255; its neighbours are ordinary public space.
    assert _alert("100.128.0.1", INTERNAL, "to_server") == ("Inbound", "100.128.0.1")
    assert _alert("100.63.255.255", INTERNAL, "to_server") == ("Inbound", "100.63.255.255")


def test_packet_direction_is_reported_as_recorded():
    def packet(direction):
        event = {"event_type": "alert", "src_ip": INTERNAL, "dest_ip": EXTERNAL,
                 "alert": {"signature": "ET TEST"}}
        if direction:
            event["direction"] = direction
        return extract(normalize(event))["key_details"]["Packet Direction"]

    assert packet("to_server") == "To Server"
    assert packet("to_client") == "To Client"
    assert packet(None) is None
