"""Normalize a raw EVE JSON event into a stable flat dict."""


def _get(event: dict, *paths: str):
    """Return the first non-None value found across the given dot-notation paths.

    An all-digit segment indexes a list, so "dns.query.0.rrname" reaches into
    EVE's list-valued sections. Suricata puts several of the fields analysts
    care about behind a list: alerts carry dns.query[], and DNS events carry
    dns.queries[] and dns.answers[].
    """
    for path in paths:
        obj = event
        for key in path.split("."):
            if isinstance(obj, dict):
                obj = obj.get(key)
            elif isinstance(obj, list) and key.isdigit():
                index = int(key)
                obj = obj[index] if index < len(obj) else None
            else:
                obj = None
                break
        if obj is not None:
            return obj
    return None


def _get_es(event: dict, *keys: str):
    """Look up values from the flat-key ES fields dict attached by the loader.

    ES fields use literal dot-notation key names (e.g. ``"geoip.src.city_name"``)
    rather than nested dicts, so standard ``_get`` cannot navigate them.
    """
    es = event.get("_es_fields")
    if not es:
        return None
    for key in keys:
        val = es.get(key)
        if val is not None:
            return val
    return None


def _meta(event: dict, key: str):
    """Look up ``alert.metadata.<key>`` across every supported EVE shape.

    Rule metadata is the richest part of an ET/Suricata alert (MITRE mapping,
    CVE, CISA KEV tagging, rule confidence) and appears under all three path
    families, so every metadata field needs the same three-way lookup.
    """
    return (
        _get(event, f"alert.metadata.{key}", f"suricata.eve.alert.metadata.{key}")
        or _get_es(event, f"alert.metadata.{key}")
    )


def normalize(event: dict) -> dict:
    """Return a flat dict with stable keys regardless of EVE variant (native vs ECS/Filebeat)."""
    return {
        # Top-level metadata
        "event_type": _get(event, "event_type", "suricata.eve.event_type"),
        "timestamp":  _get(event, "timestamp",  "suricata.eve.timestamp", "@timestamp"),
        # Network 5-tuple
        "src_ip":    _get(event, "src_ip",   "suricata.eve.src_ip",   "source.ip"),
        "src_port":  _get(event, "src_port",  "suricata.eve.src_port",  "source.port"),
        "dest_ip":   _get(event, "dest_ip",   "suricata.eve.dest_ip",   "destination.ip"),
        "dest_port": _get(event, "dest_port", "suricata.eve.dest_port", "destination.port"),
        "proto":     _get(event, "proto",     "suricata.eve.proto",     "network.transport"),
        # Direction — top-level field in native EVE; also check legacy paths
        "flow_direction": _get(event, "direction", "flow.direction", "suricata.eve.flow.direction"),
        # Who opened the flow. Suricata 7 records it on alerts, where src_ip is
        # the triggering packet's source and so is the server on a to_client hit.
        "flow_src_ip": _get(event, "flow.src_ip", "suricata.eve.flow.src_ip"),
        # Alert fields
        "alert_signature":  _get(event, "alert.signature",  "suricata.eve.alert.signature"),
        "alert_category":   _get(event, "alert.category",   "suricata.eve.alert.category"),
        "alert_severity":   _get(event, "alert.severity",   "suricata.eve.alert.severity"),
        "alert_signature_id": (
            _get(event, "alert.signature_id", "suricata.eve.alert.signature_id")
            or _get_es(event, "alert.signature_id")
        ),
        # Correlation keys — community_id is the pivot into Zeek/Arkime/Elastic.
        "community_id": (
            _get(event, "community_id", "suricata.eve.community_id", "network.community_id")
            or _get_es(event, "community_id")
        ),
        "app_proto": (
            _get(event, "app_proto", "suricata.eve.app_proto")
            or _get_es(event, "app_proto")
        ),
        # HTTP fields
        "http_hostname":   _get(event, "http.hostname",    "suricata.eve.http.hostname"),
        "http_url":        _get(event, "http.url",         "suricata.eve.http.url"),
        "http_method":     _get(event, "http.http_method", "suricata.eve.http.http_method"),
        "http_user_agent": _get(event, "http.http_user_agent", "suricata.eve.http.http_user_agent", "user_agent.original"),
        "http_status":       _get(event, "http.status",       "suricata.eve.http.status"),
        "http_content_type": _get(event, "http.http_content_type",
                                  "suricata.eve.http.http_content_type"),
        "http_length":       _get(event, "http.length",       "suricata.eve.http.length"),
        # DNS fields — three shapes in the wild: alerts embed dns.query[], DNS
        # events use dns.queries[]/dns.answers[], and Suricata 4-era logs put
        # rrname straight on the dns object.
        "dns_query_name": _get(
            event,
            "dns.query.0.rrname", "dns.queries.0.rrname", "dns.rrname",
            "suricata.eve.dns.query.0.rrname", "suricata.eve.dns.queries.0.rrname",
            "suricata.eve.dns.rrname", "dns.question.name",
        ),
        "dns_query_type": _get(
            event,
            "dns.query.0.rrtype", "dns.queries.0.rrtype", "dns.rrtype",
            "suricata.eve.dns.query.0.rrtype", "suricata.eve.dns.queries.0.rrtype",
            "suricata.eve.dns.rrtype", "dns.question.type",
        ),
        "dns_rcode":   _get(event, "dns.rcode", "suricata.eve.dns.rcode"),
        "dns_answers": _get(event, "dns.answers", "suricata.eve.dns.answers"),
        # TLS fields
        "tls_sni":     _get(event, "tls.sni",     "suricata.eve.tls.sni"),
        "tls_version": _get(event, "tls.version", "suricata.eve.tls.version"),
        "tls_ja3":     _get(event, "tls.ja3.hash", "suricata.eve.tls.ja3.hash"),
        "tls_ja3s":    _get(event, "tls.ja3s.hash", "suricata.eve.tls.ja3s.hash"),
        "tls_subject": _get(event, "tls.subject",  "suricata.eve.tls.subject"),
        "tls_issuerdn": _get(event, "tls.issuerdn", "suricata.eve.tls.issuerdn"),
        # Fileinfo — the payload side of a transfer.
        "fileinfo_filename": _get(event, "fileinfo.filename", "suricata.eve.fileinfo.filename"),
        "fileinfo_magic":    _get(event, "fileinfo.magic",    "suricata.eve.fileinfo.magic"),
        "fileinfo_md5":      _get(event, "fileinfo.md5",      "suricata.eve.fileinfo.md5"),
        "fileinfo_sha256":   _get(event, "fileinfo.sha256",   "suricata.eve.fileinfo.sha256"),
        "fileinfo_size":     _get(event, "fileinfo.size",     "suricata.eve.fileinfo.size"),
        "fileinfo_stored":   _get(event, "fileinfo.stored",   "suricata.eve.fileinfo.stored"),
        "fileinfo_state":    _get(event, "fileinfo.state",    "suricata.eve.fileinfo.state"),
        # Anomaly — decoder/stream/applayer engine events, no signature attached.
        "anomaly_type":  _get(event, "anomaly.type",  "suricata.eve.anomaly.type"),
        "anomaly_event": _get(event, "anomaly.event", "suricata.eve.anomaly.event"),
        "anomaly_layer": _get(event, "anomaly.layer", "suricata.eve.anomaly.layer"),
        # SSH — the banners each side announced, and the HASSH fingerprints of
        # their key-exchange offers (Suricata 5+, when ssh hassh is enabled).
        "ssh_client_proto":    _get(event, "ssh.client.proto_version",
                                    "suricata.eve.ssh.client.proto_version"),
        "ssh_client_software": _get(event, "ssh.client.software_version",
                                    "suricata.eve.ssh.client.software_version"),
        "ssh_client_hassh":    _get(event, "ssh.client.hassh.hash",
                                    "suricata.eve.ssh.client.hassh.hash"),
        "ssh_server_proto":    _get(event, "ssh.server.proto_version",
                                    "suricata.eve.ssh.server.proto_version"),
        "ssh_server_software": _get(event, "ssh.server.software_version",
                                    "suricata.eve.ssh.server.software_version"),
        "ssh_server_hassh":    _get(event, "ssh.server.hassh.hash",
                                    "suricata.eve.ssh.server.hassh.hash"),
        # Alert metadata — all values are list-valued in EVE; the extractor flattens them.
        "alert_cve":                  _meta(event, "cve"),
        "alert_signature_severity":   _meta(event, "signature_severity"),
        "alert_confidence":           _meta(event, "confidence"),
        "alert_tag":                  _meta(event, "tag"),
        "alert_attack_target":        _meta(event, "attack_target"),
        "alert_affected_product":     _meta(event, "affected_product"),
        "alert_mitre_tactic_id":      _meta(event, "mitre_tactic_id"),
        "alert_mitre_tactic_name":    _meta(event, "mitre_tactic_name"),
        "alert_mitre_technique_id":   _meta(event, "mitre_technique_id"),
        "alert_mitre_technique_name": _meta(event, "mitre_technique_name"),
        # Flow volume — useful for spotting exfil and beaconing.
        "flow_bytes_toserver": _get(event, "flow.bytes_toserver", "suricata.eve.flow.bytes_toserver"),
        "flow_bytes_toclient": _get(event, "flow.bytes_toclient", "suricata.eve.flow.bytes_toclient"),
        "flow_pkts_toserver": _get(event, "flow.pkts_toserver", "suricata.eve.flow.pkts_toserver"),
        "flow_pkts_toclient": _get(event, "flow.pkts_toclient", "suricata.eve.flow.pkts_toclient"),
        "flow_state":  _get(event, "flow.state",  "suricata.eve.flow.state"),
        "flow_reason": _get(event, "flow.reason", "suricata.eve.flow.reason"),
        "flow_age":    _get(event, "flow.age",    "suricata.eve.flow.age"),
        "flow_start":  _get(event, "flow.start",  "suricata.eve.flow.start"),
        "flow_end":    _get(event, "flow.end",    "suricata.eve.flow.end"),
        # GeoIP — populated by Suricata's geoip module or Logstash/ES enrichment.
        # Native EVE paths checked first; ES-enriched flat fields used as fallback.
        "geoip_src_country": (
            _get(event, "src_ip_info.country_code", "source.geo.country_iso_code")
            or _get_es(event, "geoip.src_country.country_name", "geoip.src.country_name")
        ),
        "geoip_src_city": (
            _get(event, "src_ip_info.city", "source.geo.city_name")
            or _get_es(event, "geoip.src.city_name")
        ),
        "geoip_dest_country": (
            _get(event, "dest_ip_info.country_code", "destination.geo.country_iso_code")
            or _get_es(event, "geoip.dest_country.country_name", "geoip.dest.country_name")
        ),
        "geoip_dest_city": (
            _get(event, "dest_ip_info.city", "destination.geo.city_name")
            or _get_es(event, "geoip.dest.city_name")
        ),
        # Keep the original for any ad-hoc access
        "_raw": event,
    }
