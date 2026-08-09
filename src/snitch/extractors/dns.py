"""Extract key details and IOCs from a normalized Suricata dns event.

DNS is where DGA beaconing and tunnelling show themselves, so the answer
section matters as much as the question: a burst of NXDOMAIN is the signal,
and the addresses a name did resolve to are the pivot.
"""
from snitch.extractors._common import (
    dns_roles, geo_for, network_details, network_iocs, peer_context, prune,
)


def _answers(raw):
    """Return the answer list, tolerating the single-dict shape some exports use."""
    if raw is None:
        return []
    return raw if isinstance(raw, list) else [raw]


def _rdata(answers) -> str | None:
    """Join the addresses/targets a query resolved to, in answer order."""
    values = [a.get("rdata") for a in answers if isinstance(a, dict) and a.get("rdata")]
    return ", ".join(str(v) for v in values) or None


def extract(norm: dict) -> dict:
    """Return ``{"key_details": {...}, "iocs": {...}}`` for a normalized dns event."""
    ctx = peer_context(norm)
    answers = _answers(norm.get("dns_answers"))
    resolved = _rdata(answers)
    rcode = norm.get("dns_rcode")

    # Neither peer of a DNS lookup is an indicator on its own: one is a
    # resolver and the other is the host that asked. Naming the roles is more
    # use than labelling either of them "suspicious", and it keeps an analyst
    # from copying the organisation's own resolver into a blocklist.
    roles = dns_roles(norm)
    client, resolver = roles if roles else (norm.get("src_ip"), norm.get("dest_ip"))
    client_country, client_city = geo_for(norm, client)

    key_details = {
        "Query Name":       norm.get("dns_query_name"),
        "Query Type":       norm.get("dns_query_type"),
        "Response Code":    rcode,
        # NXDOMAIN on its own is unremarkable; it is the rate that tells the
        # story, which --summary is what surfaces.
        "Unresolved":       "Yes (NXDOMAIN)" if rcode == "NXDOMAIN" else None,
        "Answer Count":     len(answers) if answers else None,
        "Resolved Address": resolved,
        "Querying Host":    client,
        "DNS Server":       resolver,
        **network_details(norm, ctx),
    }

    net = network_iocs(norm, ctx)
    iocs = prune({
        # The domain, and whatever it resolved to, are the indicators here.
        "Domain":           norm.get("dns_query_name"),
        "Resolved Address": resolved,
        # Not an indicator, the asset to go and look at: on a DGA hit this is
        # the machine running the malware.
        "Querying Host":    client,
        "GeoIP Country":    client_country,
        "GeoIP City":       client_city,
        "Community ID":     net["Community ID"],
    })

    return {"key_details": key_details, "iocs": iocs}
