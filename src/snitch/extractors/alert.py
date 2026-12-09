"""Extract key details and IOCs from a normalized Suricata alert event."""
from snitch.extractors._common import (
    flatten, is_kev, labelled_id, network_details, network_iocs, peer_context,
    prune, resolver_aware,
)


def extract(norm: dict) -> dict:
    """Return ``{"key_details": {...}, "iocs": {...}}`` for a normalized alert event.

    All fields are best-effort: missing values are omitted from iocs and left
    as None in key_details (the formatter skips None values).
    """
    # resolver_aware only changes anything on an outbound DNS lookup, where the
    # peer picked is the organisation's own resolver rather than anything
    # hostile. A rule like "DNS Query to DGA Domain" would otherwise put the
    # resolver in the indicator list and the infected host nowhere in it.
    ctx = resolver_aware(norm, peer_context(norm))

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
        # allowed or blocked: whether an IPS stopped it decides the urgency.
        "Action":            norm.get("alert_action"),
        "Rule Severity":     flatten(norm.get("alert_signature_severity")),
        "Confidence":        flatten(norm.get("alert_confidence")),
        # Only surfaced when true — a "No" on every benign alert would be noise.
        "Known Exploited":   "Yes (CISA KEV)" if is_kev(norm.get("alert_tag")) else None,
        "CVE":               flatten(norm.get("alert_cve"), underscore_to="-"),
        "MITRE Tactic":      labelled_id(norm.get("alert_mitre_tactic_name"),
                                         norm.get("alert_mitre_tactic_id")),
        "MITRE Technique":   labelled_id(norm.get("alert_mitre_technique_name"),
                                         norm.get("alert_mitre_technique_id")),
        "Attack Target":     flatten(norm.get("alert_attack_target"), underscore_to=" "),
        "Affected Product":  flatten(norm.get("alert_affected_product"), underscore_to=" "),
        **network_details(norm, ctx),
        "Bytes To Server":   norm.get("flow_bytes_toserver"),
        "Bytes To Client":   norm.get("flow_bytes_toclient"),
    }

    net = network_iocs(norm, ctx)
    iocs = prune({
        "Suspicious IP":   net["Suspicious IP"],
        "Suspicious Host": net["Suspicious Host"],
        "Protocol String": proto_string,
        "URL Path":        norm.get("http_url"),
        "User-Agent":      norm.get("http_user_agent"),
        "GeoIP Country":   net["GeoIP Country"],
        "GeoIP City":      net["GeoIP City"],
        "Community ID":    net["Community ID"],
    })

    return {"key_details": key_details, "iocs": iocs}
