"""Extract key details and IOCs from a normalized Suricata alert event."""
import ipaddress

# Maps Suricata flow direction values to human-readable labels
_DIRECTION_LABELS = {
    "to_server":  "Inbound -> Server",
    "toserver":   "Inbound -> Server",
    "to_client":  "Outbound -> Client",
    "toclient":   "Outbound -> Client",
}


def _is_private(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _flatten(raw, underscore_to: str | None = None) -> str | None:
    """Join Suricata rule metadata into a display string.

    Metadata is list-valued in native EVE ("cve": ["CVE_2021_41773"]) but an
    Elasticsearch export may collapse a single-element list to a bare string,
    so both shapes are accepted. *underscore_to* replaces the underscores that
    Suricata uses in place of spaces and hyphens — "-" recovers a CVE ID, " "
    makes "File_And_Directory_Discovery" readable.
    """
    if raw is None:
        return None
    items = raw if isinstance(raw, list) else [raw]
    parts = [str(item) for item in items if item not in (None, "")]
    if underscore_to is not None:
        parts = [part.replace("_", underscore_to) for part in parts]
    return ", ".join(parts) or None


def _labelled_id(name, ident) -> str | None:
    """Render a MITRE pair as "Discovery (TA0007)", tolerating either half missing."""
    label = _flatten(name, underscore_to=" ")
    code = _flatten(ident)
    if label and code:
        return f"{label} ({code})"
    return label or code


def _is_kev(tags) -> bool:
    """True when the rule carries the CISA Known Exploited Vulnerabilities tag."""
    if tags is None:
        return False
    items = tags if isinstance(tags, list) else [tags]
    return any(str(tag).strip().upper() == "CISA_KEV" for tag in items)


def extract(norm: dict) -> dict:
    """Return ``{"key_details": {...}, "iocs": {...}}`` for a normalized alert event.

    All fields are best-effort: missing values are omitted from iocs and left
    as None in key_details (the formatter skips None values).
    """
    direction_raw = norm.get("flow_direction")

    # When direction is absent, infer from RFC1918 ranges:
    #   src private + dest public  → outbound (internal host hitting external)
    #   src public  + dest private → inbound  (external attacker hitting internal)
    if direction_raw is None:
        src_priv  = _is_private(norm.get("src_ip"))
        dest_priv = _is_private(norm.get("dest_ip"))
        if src_priv and not dest_priv:
            direction_raw = "to_client"   # outbound: suspicious IP is dest
        elif not src_priv and dest_priv:
            direction_raw = "to_server"   # inbound: suspicious IP is src

    direction = _DIRECTION_LABELS.get(direction_raw, direction_raw)

    # Choose which IP is "suspicious" for the IOC block based on traffic direction.
    # Inbound → attacker is the source; outbound (C2/exfil) → attacker is the dest.
    if direction_raw in ("to_server", "toserver"):
        ioc_ip      = norm.get("src_ip")
        ioc_country = norm.get("geoip_src_country")
        ioc_city    = norm.get("geoip_src_city")
    elif direction_raw in ("to_client", "toclient"):
        ioc_ip      = norm.get("dest_ip")
        ioc_country = norm.get("geoip_dest_country")
        ioc_city    = norm.get("geoip_dest_city")
    else:
        # Both IPs private or direction truly unknown — default to src
        ioc_ip      = norm.get("src_ip")
        ioc_country = norm.get("geoip_src_country") or norm.get("geoip_dest_country")
        ioc_city    = norm.get("geoip_src_city")    or norm.get("geoip_dest_city")

    # Best application-layer identifier for "suspicious protocol string"
    proto_string = (
        norm.get("tls_sni")
        or norm.get("dns_query_name")
        or norm.get("http_hostname")
        or norm.get("proto")
    )

    key_details = {
        "Alert Signature":   norm.get("alert_signature"),
        "Signature ID":      norm.get("alert_signature_id"),
        "Category":          norm.get("alert_category"),
        "Severity":          norm.get("alert_severity"),
        "Rule Severity":     _flatten(norm.get("alert_signature_severity")),
        "Confidence":        _flatten(norm.get("alert_confidence")),
        # Only surfaced when true — a "No" on every benign alert would be noise.
        "Known Exploited":   "Yes (CISA KEV)" if _is_kev(norm.get("alert_tag")) else None,
        "CVE":               _flatten(norm.get("alert_cve"), underscore_to="-"),
        "MITRE Tactic":      _labelled_id(norm.get("alert_mitre_tactic_name"),
                                          norm.get("alert_mitre_tactic_id")),
        "MITRE Technique":   _labelled_id(norm.get("alert_mitre_technique_name"),
                                          norm.get("alert_mitre_technique_id")),
        "Attack Target":     _flatten(norm.get("alert_attack_target"), underscore_to=" "),
        "Affected Product":  _flatten(norm.get("alert_affected_product"), underscore_to=" "),
        "Time Observed":     norm.get("timestamp"),
        "Network Direction": direction,
        "Source IP":         norm.get("src_ip"),
        "Source Port":       norm.get("src_port"),
        "Destination IP":    norm.get("dest_ip"),
        "Destination Port":  norm.get("dest_port"),
        "Protocol":          norm.get("proto"),
        "App Protocol":      norm.get("app_proto"),
        "Bytes To Server":   norm.get("flow_bytes_toserver"),
        "Bytes To Client":   norm.get("flow_bytes_toclient"),
    }

    ioc_candidates = {
        "Suspicious IP":   ioc_ip,
        "Protocol String": proto_string,
        "URL Path":        norm.get("http_url"),
        "User-Agent":      norm.get("http_user_agent"),
        "GeoIP Country":   ioc_country,
        "GeoIP City":      ioc_city,
        # Not an indicator as such, but the key analysts copy out to pivot
        # into Zeek/Arkime/Elastic for the rest of the session.
        "Community ID":    norm.get("community_id"),
    }
    iocs = {k: v for k, v in ioc_candidates.items() if v is not None}

    return {"key_details": key_details, "iocs": iocs}
