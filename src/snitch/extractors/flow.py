"""Extract key details and IOCs from a normalized Suricata flow event.

Flow records carry no signature, so the only thing to read is shape and
volume. That is exactly what exfiltration looks like: a long-lived session
where far more went out than came back.
"""
from snitch.extractors._common import network_details, network_iocs, peer_context, prune

# Below this an asymmetric ratio means nothing - a DNS query is "10x egress"
# and entirely normal. Roughly a megabyte is where volume starts to matter.
_EGRESS_FLOOR_BYTES = 1_000_000


def _egress_ratio(to_server, to_client):
    """How lopsided the transfer was, or None when the question is meaningless."""
    if not isinstance(to_server, int) or not isinstance(to_client, int):
        return None
    if to_server < _EGRESS_FLOOR_BYTES:
        return None
    if to_client <= 0:
        return "outbound only"
    return f"{to_server / to_client:.1f}x outbound"


def extract(norm: dict) -> dict:
    """Return ``{"key_details": {...}, "iocs": {...}}`` for a normalized flow event."""
    ctx = peer_context(norm)
    to_server = norm.get("flow_bytes_toserver")
    to_client = norm.get("flow_bytes_toclient")

    total = None
    if isinstance(to_server, int) and isinstance(to_client, int):
        total = to_server + to_client

    key_details = {
        "Flow State":        norm.get("flow_state"),
        "Close Reason":      norm.get("flow_reason"),
        "Age (s)":           norm.get("flow_age"),
        "Flow Start":        norm.get("flow_start"),
        "Flow End":          norm.get("flow_end"),
        "Packets To Server": norm.get("flow_pkts_toserver"),
        "Packets To Client": norm.get("flow_pkts_toclient"),
        "Bytes To Server":   to_server,
        "Bytes To Client":   to_client,
        "Total Bytes":       total,
        "Egress Ratio":      _egress_ratio(to_server, to_client),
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
