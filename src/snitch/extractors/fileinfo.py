"""Extract key details and IOCs from a normalized Suricata fileinfo event.

This is the one event type that yields a hash, which is the indicator that
travels furthest: it can be searched in threat intel and on the endpoint,
long after the addresses involved have gone stale.
"""
from snitch.extractors._common import network_details, network_iocs, peer_context, prune


def extract(norm: dict) -> dict:
    """Return ``{"key_details": {...}, "iocs": {...}}`` for a normalized fileinfo event."""
    ctx = peer_context(norm)
    stored = norm.get("fileinfo_stored")

    key_details = {
        "File Name":    norm.get("fileinfo_filename"),
        "File Magic":   norm.get("fileinfo_magic"),
        "File Size":    norm.get("fileinfo_size"),
        "Transfer State": norm.get("fileinfo_state"),
        # Whether the sensor kept a copy decides if the analyst can go and
        # detonate it, so it is worth saying either way.
        "Stored":       None if stored is None else ("Yes" if stored else "No"),
        "MD5":          norm.get("fileinfo_md5"),
        "SHA256":       norm.get("fileinfo_sha256"),
        **network_details(norm, ctx),
    }

    net = network_iocs(norm, ctx)
    iocs = prune({
        "Suspicious IP": net["Suspicious IP"],
        "Suspicious Host": net["Suspicious Host"],
        "File Name":     norm.get("fileinfo_filename"),
        "MD5":           norm.get("fileinfo_md5"),
        "SHA256":        norm.get("fileinfo_sha256"),
        "Domain":        norm.get("http_hostname"),
        "URL Path":      norm.get("http_url"),
        "GeoIP Country": net["GeoIP Country"],
        "GeoIP City":    net["GeoIP City"],
        "Community ID":  net["Community ID"],
    })

    return {"key_details": key_details, "iocs": iocs}
