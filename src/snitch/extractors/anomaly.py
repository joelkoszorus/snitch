"""Extract key details and IOCs from a normalized Suricata anomaly event.

Anomalies come from the engine rather than a rule, so there is no signature
and no severity to sort on. They are worth reading anyway: a run of decoder
anomalies from one source is usually evasion or a malformed-packet attack.
"""
from snitch.extractors._common import network_details, network_iocs, peer_context, prune

# What each anomaly layer is actually telling the analyst.
_TYPE_MEANING = {
    "decode":   "Malformed packet at the decode layer",
    "stream":   "TCP stream reassembly irregularity",
    "applayer": "Application-layer parser could not follow the session",
}


def extract(norm: dict) -> dict:
    """Return ``{"key_details": {...}, "iocs": {...}}`` for a normalized anomaly event."""
    ctx = peer_context(norm)
    anomaly_type = norm.get("anomaly_type")

    key_details = {
        "Anomaly Type":  anomaly_type,
        "Anomaly Event": norm.get("anomaly_event"),
        "Parser Layer":  norm.get("anomaly_layer"),
        "Meaning":       _TYPE_MEANING.get(anomaly_type),
        **network_details(norm, ctx),
    }

    net = network_iocs(norm, ctx)
    iocs = prune({
        "Suspicious IP": net["Suspicious IP"],
        "Suspicious Host": net["Suspicious Host"],
        "GeoIP Country": net["GeoIP Country"],
        "GeoIP City":    net["GeoIP City"],
        "Community ID":  net["Community ID"],
    })

    return {"key_details": key_details, "iocs": iocs}
