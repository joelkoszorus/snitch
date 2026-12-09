"""Extract key details and IOCs from a normalized Suricata http event.

The request line plus the User-Agent is usually enough to separate a scanner
from a browser, and the response status says whether the attempt landed.
"""
from snitch.extractors._common import network_details, network_iocs, peer_context, prune


def extract(norm: dict) -> dict:
    """Return ``{"key_details": {...}, "iocs": {...}}`` for a normalized http event."""
    ctx = peer_context(norm)
    status = norm.get("http_status")

    key_details = {
        "Host":            norm.get("http_hostname"),
        "Method":          norm.get("http_method"),
        "URL Path":        norm.get("http_url"),
        "Status":          status,
        # A 2xx on a probe means the probe worked, which is the difference
        # between noise and an incident.
        "Request Served":  _served(status),
        "Content Type":    norm.get("http_content_type"),
        "Response Length": norm.get("http_length"),
        "User-Agent":      norm.get("http_user_agent"),
        **network_details(norm, ctx),
    }

    net = network_iocs(norm, ctx)
    iocs = prune({
        "Suspicious IP": net["Suspicious IP"],
        "Suspicious Host": net["Suspicious Host"],
        "Domain":        norm.get("http_hostname"),
        "URL Path":      norm.get("http_url"),
        "User-Agent":    norm.get("http_user_agent"),
        "GeoIP Country": net["GeoIP Country"],
        "GeoIP City":    net["GeoIP City"],
        "Community ID":  net["Community ID"],
    })

    return {"key_details": key_details, "iocs": iocs}


def _served(status) -> str | None:
    """Say plainly whether the server answered the request. None when unknown."""
    try:
        code = int(status)
    except (TypeError, ValueError):
        return None
    if 200 <= code < 300:
        return "Yes (2xx)"
    if 300 <= code < 400:
        return "Redirected"
    return None
