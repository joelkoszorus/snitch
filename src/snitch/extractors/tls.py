"""Extract key details and IOCs from a normalized Suricata tls event.

Payload is encrypted, so the handshake is all there is: the SNI names the
destination, and the JA3/JA3S pair fingerprints the client and server stacks -
which is what survives when the C2 rotates its domains and addresses.
"""
from snitch.extractors._common import network_details, network_iocs, peer_context, prune


def extract(norm: dict) -> dict:
    """Return ``{"key_details": {...}, "iocs": {...}}`` for a normalized tls event."""
    ctx = peer_context(norm)

    key_details = {
        "SNI":          norm.get("tls_sni"),
        "TLS Version":  norm.get("tls_version"),
        "Subject":      norm.get("tls_subject"),
        "Issuer":       norm.get("tls_issuerdn"),
        "JA3":          norm.get("tls_ja3"),
        "JA3S":         norm.get("tls_ja3s"),
        **network_details(norm, ctx),
    }

    net = network_iocs(norm, ctx)
    iocs = prune({
        "Suspicious IP": net["Suspicious IP"],
        "Suspicious Host": net["Suspicious Host"],
        "Domain":        norm.get("tls_sni"),
        # JA3 outlives domain and address rotation, so it is the durable IOC here.
        "JA3 Hash":      norm.get("tls_ja3"),
        "JA3S Hash":     norm.get("tls_ja3s"),
        "TLS Subject":   norm.get("tls_subject"),
        "GeoIP Country": net["GeoIP Country"],
        "GeoIP City":    net["GeoIP City"],
        "Community ID":  net["Community ID"],
    })

    return {"key_details": key_details, "iocs": iocs}
