"""Normalize a raw EVE JSON event into a stable flat dict."""


def _get(event: dict, *paths: str):
    """Return the first non-None value found across the given dot-notation paths."""
    for path in paths:
        obj = event
        for key in path.split("."):
            if not isinstance(obj, dict):
                obj = None
                break
            obj = obj.get(key)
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
        # DNS fields
        "dns_query_name": _get(event, "dns.query.0.rrname", "suricata.eve.dns.query.0.rrname"),
        "dns_query_type": _get(event, "dns.query.0.rrtype", "suricata.eve.dns.query.0.rrtype"),
        # TLS fields
        "tls_sni":     _get(event, "tls.sni",     "suricata.eve.tls.sni"),
        "tls_version": _get(event, "tls.version", "suricata.eve.tls.version"),
        "tls_ja3":     _get(event, "tls.ja3.hash", "suricata.eve.tls.ja3.hash"),
        "tls_subject": _get(event, "tls.subject",  "suricata.eve.tls.subject"),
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
