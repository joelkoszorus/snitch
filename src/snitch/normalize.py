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


# UniFi CyberSecure reports a risk level where Suricata reports a severity.
# It follows the rule's priority (ET SCAN rules are priority 2 and arrive as
# "medium"), so it maps straight back onto Suricata's inverted scale.
_RISK_SEVERITY = {"high": 1, "medium": 2, "low": 3}


def _risk_severity(risk):
    """Suricata severity for a UniFi risk level, or None when there is none."""
    return _RISK_SEVERITY.get(risk.strip().lower()) if isinstance(risk, str) else None


def _as_int(value):
    """An all-digit string as an int. CEF carries every number as text."""
    if isinstance(value, str) and value.strip().isdigit():
        return int(value)
    return value


def _upper(value):
    return value.upper() if isinstance(value, str) else value


def _lower(value):
    return value.lower() if isinstance(value, str) else value


def _ecs_event_type(event: dict):
    """The EVE event_type of a document written in Elastic Common Schema.

    Sources other than Suricata's own EVE output (UniFi CyberSecure through
    Filebeat's CEF module, or a Kibana security alert raised on one) carry no
    event_type. An intrusion-detection event naming the rule it tripped is an
    alert in every sense snitch cares about. Everything else is left alone
    rather than guessed at: a Kibana alert from a rule that is not an IDS
    signature, such as "unknown client joined", is not one.
    """
    if _get(event, "cef.extensions.UNIFIipsSignature"):
        return "alert"
    categories = _get(event, "event.category")
    if not isinstance(categories, list):
        categories = [categories]
    if "intrusion_detection" in categories and _get(event, "rule.name"):
        return "alert"
    return None


def normalize(event: dict) -> dict:
    """Return a flat dict with stable keys regardless of EVE variant (native vs ECS/Filebeat)."""
    return {
        # Top-level metadata
        "event_type": (
            _get(event, "event_type", "suricata.eve.event_type")
            or _ecs_event_type(event)
        ),
        # On a Kibana security alert, @timestamp is when the detection rule
        # ran, minutes after the event; original_time is when it happened.
        "timestamp":  _get(event, "timestamp", "suricata.eve.timestamp",
                           "kibana.alert.original_time", "@timestamp"),
        # Network 5-tuple
        "src_ip":    _get(event, "src_ip", "suricata.eve.src_ip", "source.ip",
                          "cef.extensions.sourceAddress"),
        "src_port":  _get(event, "src_port",  "suricata.eve.src_port",  "source.port"),
        "dest_ip":   _get(event, "dest_ip", "suricata.eve.dest_ip", "destination.ip",
                          "cef.extensions.destinationAddress"),
        "dest_port": _get(event, "dest_port", "suricata.eve.dest_port", "destination.port"),
        # ECS writes the transport in lower case ("tcp"); EVE in upper.
        # The name the sensor knows a host by: ECS source.domain, or the
        # alias (else hostname) UniFi has for a client it recognises. When
        # UniFi recognises a client it sends this instead of the address,
        # in the structured fields and the message alike, so for those
        # alerts the name is all there is.
        "src_hostname":  _get(event, "source.domain", "cef.extensions.UNIFIsrcClientAlias",
                              "cef.extensions.UNIFIsrcClientHostname"),
        "dest_hostname": _get(event, "destination.domain", "cef.extensions.UNIFIdstClientAlias",
                              "cef.extensions.UNIFIdstClientHostname"),
        "proto":     _upper(_get(event, "proto", "suricata.eve.proto", "network.transport")),
        # Direction — top-level field in native EVE; also check legacy paths
        "flow_direction": _get(event, "direction", "flow.direction", "suricata.eve.flow.direction"),
        # Who opened the flow. Suricata 7 records it on alerts, where src_ip is
        # the triggering packet's source and so is the server on a to_client hit.
        "flow_src_ip": _get(event, "flow.src_ip", "suricata.eve.flow.src_ip"),
        # Which way the flow crossed the network edge, when the sensor itself
        # says so. Unlike EVE's packet direction above, this is the answer.
        "network_direction": _get(event, "network.direction", "cef.extensions.UNIFIdirection"),
        # Alert fields
        # rule.* is where ECS puts the signature that fired; UniFi's CEF
        # extensions carry it too, and they are all a Kibana alert keeps.
        "alert_signature":  _get(event, "alert.signature", "suricata.eve.alert.signature",
                                 "rule.name", "cef.extensions.UNIFIipsSignature"),
        "alert_category":   _get(event, "alert.category", "suricata.eve.alert.category",
                                 "rule.category", "cef.extensions.UNIFIpolicyName"),
        "alert_severity":   (
            _get(event, "alert.severity", "suricata.eve.alert.severity")
            or _risk_severity(_get(event, "unifi.ips.risk", "cef.extensions.UNIFIrisk"))
        ),
        # Whether an IPS stopped it, which decides how urgent the alert is.
        "alert_action":     _get(event, "alert.action", "suricata.eve.alert.action",
                                 "unifi.ips.action", "cef.extensions.deviceAction"),
        "alert_signature_id": _as_int(
            _get(event, "alert.signature_id", "suricata.eve.alert.signature_id",
                 "rule.id", "cef.extensions.UNIFIipsSignatureId")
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
            # ECS names the application in its own case ("SSH"); EVE in lower.
            or _lower(_get(event, "network.application"))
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
        # UniFi counts from the source's side: what it sent went to the server.
        "flow_bytes_toserver": _as_int(_get(event, "flow.bytes_toserver", "suricata.eve.flow.bytes_toserver",
                                            "source.bytes", "cef.extensions.UNIFIbytesSent")),
        "flow_bytes_toclient": _as_int(_get(event, "flow.bytes_toclient", "suricata.eve.flow.bytes_toclient",
                                            "destination.bytes", "cef.extensions.UNIFIbytesReceived")),
        "flow_pkts_toserver": _as_int(_get(event, "flow.pkts_toserver", "suricata.eve.flow.pkts_toserver",
                                           "source.packets", "cef.extensions.UNIFIpacketsSent")),
        "flow_pkts_toclient": _as_int(_get(event, "flow.pkts_toclient", "suricata.eve.flow.pkts_toclient",
                                           "destination.packets", "cef.extensions.UNIFIpacketsReceived")),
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
