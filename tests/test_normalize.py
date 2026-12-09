"""Tests for field normalization across EVE variants."""
from snitch.normalize import normalize

NATIVE = {
    "event_type": "alert",
    "timestamp": "2026-03-10T04:07:43.014112+0000",
    "src_ip": "198.51.100.42",
    "src_port": 54321,
    "dest_ip": "10.0.0.5",
    "dest_port": 80,
    "proto": "TCP",
    "app_proto": "http",
    "community_id": "1:abc=",
    "direction": "to_server",
    "alert": {
        "signature": "ET TEST Native",
        "category": "Test Category",
        "severity": 1,
        "signature_id": 2034125,
        "metadata": {
            "cve": ["CVE_2021_41773"],
            "mitre_tactic_id": ["TA0007"],
            "mitre_technique_name": ["File_And_Directory_Discovery"],
            "signature_severity": ["Major"],
            "tag": ["CISA_KEV"],
        },
    },
    "flow": {"bytes_toserver": 1200, "bytes_toclient": 1102},
}

PREFIXED = {
    "suricata": {
        "eve": {
            "event_type": "alert",
            "timestamp": "2026-03-10T04:07:43.014112+0000",
            "src_ip": "198.51.100.42",
            "alert": {
                "signature": "ET TEST Prefixed",
                "severity": 2,
                "signature_id": 111,
                "metadata": {"cve": ["CVE_2020_1234"]},
            },
        }
    }
}

ECS = {
    "event_type": "alert",
    "@timestamp": "2026-03-10T04:07:43.014Z",
    "source": {"ip": "198.51.100.42", "port": 443, "geo": {"country_iso_code": "RU", "city_name": "Moscow"}},
    "destination": {"ip": "10.0.0.5", "port": 80, "geo": {"country_iso_code": "US"}},
    "network": {"transport": "TCP", "community_id": "1:ecs="},
    "user_agent": {"original": "curl/7.68.0"},
}


# --- Native EVE ---------------------------------------------------------------

def test_native_core_fields():
    n = normalize(NATIVE)
    assert n["event_type"] == "alert"
    assert n["src_ip"] == "198.51.100.42"
    assert n["dest_port"] == 80
    assert n["proto"] == "TCP"
    assert n["flow_direction"] == "to_server"


def test_native_enrichment_fields():
    n = normalize(NATIVE)
    assert n["alert_signature_id"] == 2034125
    assert n["community_id"] == "1:abc="
    assert n["app_proto"] == "http"
    assert n["flow_bytes_toserver"] == 1200
    assert n["flow_bytes_toclient"] == 1102


def test_native_metadata_stays_list_valued():
    """Metadata is list-valued in EVE; flattening is the extractor's job."""
    n = normalize(NATIVE)
    assert n["alert_cve"] == ["CVE_2021_41773"]
    assert n["alert_mitre_tactic_id"] == ["TA0007"]
    assert n["alert_signature_severity"] == ["Major"]
    assert n["alert_tag"] == ["CISA_KEV"]


# --- suricata.eve.* prefixed --------------------------------------------------

def test_prefixed_paths_resolve():
    n = normalize(PREFIXED)
    assert n["alert_signature"] == "ET TEST Prefixed"
    assert n["alert_severity"] == 2
    assert n["alert_signature_id"] == 111


def test_prefixed_metadata_resolves():
    """Regression: alert_cve used to check only the bare alert.metadata path."""
    assert normalize(PREFIXED)["alert_cve"] == ["CVE_2020_1234"]


# --- ECS / Filebeat -----------------------------------------------------------

def test_ecs_paths_resolve():
    n = normalize(ECS)
    assert n["src_ip"] == "198.51.100.42"
    assert n["dest_port"] == 80
    assert n["proto"] == "TCP"
    assert n["timestamp"] == "2026-03-10T04:07:43.014Z"
    assert n["http_user_agent"] == "curl/7.68.0"
    assert n["community_id"] == "1:ecs="


def test_ecs_geoip_resolves():
    n = normalize(ECS)
    assert n["geoip_src_country"] == "RU"
    assert n["geoip_src_city"] == "Moscow"
    assert n["geoip_dest_country"] == "US"


# --- Elasticsearch flat fields ------------------------------------------------

def test_es_fields_recover_geoip_when_native_absent():
    event = dict(NATIVE)
    event["_es_fields"] = {"geoip.src.country_name": "United States", "geoip.src.city_name": "Dallas"}
    n = normalize(event)
    assert n["geoip_src_country"] == "United States"
    assert n["geoip_src_city"] == "Dallas"


def test_native_geoip_wins_over_es_fields():
    event = dict(NATIVE)
    event["src_ip_info"] = {"country_code": "RU", "city": "Moscow"}
    event["_es_fields"] = {"geoip.src.country_name": "United States"}
    assert normalize(event)["geoip_src_country"] == "RU"


def test_es_fields_recover_metadata_when_native_absent():
    """The 1c fix: metadata must fall back to the flat ES fields dict."""
    event = {"event_type": "alert", "_es_fields": {"alert.metadata.cve": "CVE_2019_0708"}}
    assert normalize(event)["alert_cve"] == "CVE_2019_0708"


def test_message_less_es_hit_normalizes_end_to_end():
    """An export lacking fields.message must still yield a usable alert.

    Regression for the gap where only single-segment keys survived, leaving
    signature, severity and all rule metadata empty.
    """
    from snitch.extractors.alert import extract
    from snitch.loader import _iter_parsed

    hit = {"_index": "x", "fields": {
        "event_type": ["alert"],
        "timestamp": ["2026-03-10T04:07:43.014Z"],
        "src_ip": ["165.245.168.176"], "dest_ip": ["10.62.0.12"],
        "dest_port": [80], "proto": ["TCP"], "direction": ["to_server"],
        "community_id": ["1:abc="],
        "alert.signature": ["ET EXPLOIT Path Traversal"],
        "alert.signature_id": [2034125],
        "alert.severity": [1],
        "alert.metadata.cve": ["CVE_2021_41773"],
        "alert.metadata.mitre_technique_id": ["T1083"],
        "alert.metadata.mitre_technique_name": ["File_And_Directory_Discovery"],
        "alert.metadata.tag": ["Proofpoint_Nexus", "CISA_KEV"],
        "geoip.src_country.country_name": ["United States"],
    }}
    result = extract(normalize(list(_iter_parsed(hit))[0]))
    kd, iocs = result["key_details"], result["iocs"]

    assert kd["Alert Signature"] == "ET EXPLOIT Path Traversal"
    assert kd["Signature ID"] == 2034125
    assert kd["Severity"] == 1
    assert kd["CVE"] == "CVE-2021-41773"
    assert kd["MITRE Technique"] == "File And Directory Discovery (T1083)"
    assert kd["Known Exploited"] == "Yes (CISA KEV)"
    assert kd["Network Direction"] == "Inbound -> Server"
    assert iocs["Suspicious IP"] == "165.245.168.176"
    assert iocs["GeoIP Country"] == "United States"
    assert iocs["Community ID"] == "1:abc="


# --- Missing data -------------------------------------------------------------

def test_absent_fields_are_none():
    n = normalize({"event_type": "alert"})
    for field in ("src_ip", "alert_signature", "alert_cve", "community_id",
                  "alert_mitre_tactic_id", "flow_bytes_toserver"):
        assert n[field] is None, field


def test_raw_event_is_preserved():
    assert normalize(NATIVE)["_raw"] is NATIVE


# --- List-indexed paths -------------------------------------------------------
# Suricata puts several fields behind a list. _get used to abandon the walk as
# soon as the cursor stopped being a dict, so every one of these read as None.

def test_alert_embedded_dns_query_list_is_read():
    n = normalize({
        "event_type": "alert",
        "dns": {"query": [{"rrname": "dga.example", "rrtype": "A"}]},
    })
    assert n["dns_query_name"] == "dga.example"
    assert n["dns_query_type"] == "A"


def test_dns_event_queries_list_is_read():
    n = normalize({
        "event_type": "dns",
        "dns": {"version": 3, "type": "answer", "rcode": "NXDOMAIN",
                "queries": [{"rrname": "queries.example", "rrtype": "AAAA"}]},
    })
    assert n["dns_query_name"] == "queries.example"
    assert n["dns_query_type"] == "AAAA"
    assert n["dns_rcode"] == "NXDOMAIN"


def test_legacy_top_level_rrname_is_read():
    n = normalize({"event_type": "dns",
                   "dns": {"type": "query", "rrname": "legacy.example", "rrtype": "TXT"}})
    assert n["dns_query_name"] == "legacy.example"


def test_query_list_wins_over_legacy_field():
    """Both shapes present: the more specific list is the one Suricata means."""
    n = normalize({
        "event_type": "alert",
        "dns": {"rrname": "legacy.example",
                "query": [{"rrname": "preferred.example", "rrtype": "A"}]},
    })
    assert n["dns_query_name"] == "preferred.example"


def test_empty_and_short_lists_do_not_raise():
    for dns in ({"query": []}, {"queries": []}, {"query": "not-a-list"}):
        assert normalize({"event_type": "dns", "dns": dns})["dns_query_name"] is None


def test_list_index_does_not_swallow_dict_lookups():
    """A key that happens to be numeric still works on a dict."""
    n = normalize({"event_type": "dns", "dns": {"query": {"0": {"rrname": "odd.example"}}}})
    assert n["dns_query_name"] == "odd.example"


# --- ssh ----------------------------------------------------------------------

SSH_BLOCK = {
    "client": {"proto_version": "2.0", "software_version": "libssh_0.9.6",
               "hassh": {"hash": "c1c596caaeb93c566b8ecf3cae9b5a9e", "string": "kex;enc;mac;cmp"}},
    "server": {"proto_version": "1.99", "software_version": "OpenSSH_3.9p1"},
}


def test_native_ssh_fields_resolve():
    n = normalize({"event_type": "ssh", "ssh": SSH_BLOCK})
    assert n["ssh_client_software"] == "libssh_0.9.6"
    assert n["ssh_client_proto"] == "2.0"
    assert n["ssh_client_hassh"] == "c1c596caaeb93c566b8ecf3cae9b5a9e"
    assert n["ssh_server_software"] == "OpenSSH_3.9p1"
    assert n["ssh_server_proto"] == "1.99"
    assert n["ssh_server_hassh"] is None


def test_prefixed_ssh_fields_resolve():
    n = normalize({"suricata": {"eve": {"event_type": "ssh", "ssh": SSH_BLOCK}}})
    assert n["event_type"] == "ssh"
    assert n["ssh_client_software"] == "libssh_0.9.6"
    assert n["ssh_client_hassh"] == "c1c596caaeb93c566b8ecf3cae9b5a9e"


def test_ssh_fields_are_none_on_other_event_types():
    n = normalize(NATIVE)
    assert all(n[k] is None for k in n if k.startswith("ssh_"))
