"""Extract key details and IOCs from a normalized Suricata ssh event.

Everything after the handshake is encrypted, so the banners and the HASSH
fingerprints are the whole story. The client banner names the tool on the far
end - a scanner, a brute-force library, a stock OpenSSH - and HASSH fingerprints
its key-exchange offer, which still identifies the tool after its banner has
been edited to blend in.
"""
from snitch.extractors._common import network_details, network_iocs, peer_context, prune


def _ssh1(norm: dict) -> str | None:
    """Name the sides that offered SSH-1, which is broken and long retired.

    A "1.5" client speaks only SSH-1, and is almost always a scanner probing
    for it. A server that answers "1.99" still accepts SSH-1 alongside SSH-2,
    which is a finding about the server rather than the client.
    """
    sides = [
        f"{side} {version}"
        for side, version in (("client", norm.get("ssh_client_proto")),
                              ("server", norm.get("ssh_server_proto")))
        if str(version or "").startswith("1.")
    ]
    return f"Yes ({', '.join(sides)})" if sides else None


def extract(norm: dict) -> dict:
    """Return ``{"key_details": {...}, "iocs": {...}}`` for a normalized ssh event."""
    ctx = peer_context(norm)

    key_details = {
        "Client Software": norm.get("ssh_client_software"),
        "Client Protocol": norm.get("ssh_client_proto"),
        "Server Software": norm.get("ssh_server_software"),
        "Server Protocol": norm.get("ssh_server_proto"),
        # Only surfaced when true, like Known Exploited on an alert.
        "SSH-1 Offered":   _ssh1(norm),
        "HASSH":           norm.get("ssh_client_hassh"),
        "HASSH Server":    norm.get("ssh_server_hassh"),
        **network_details(norm, ctx),
    }

    # The suspicious peer's own software is the indicator. On an inbound brute
    # force that is the client; when an internal host connects out to an
    # attacker's server, as a reverse tunnel does, it is the server, and the
    # internal host's stock OpenSSH banner would be no use to anyone.
    ioc_ip = ctx["ioc_ip"]
    if ioc_ip is not None and ioc_ip == norm.get("dest_ip"):
        software = {
            "Server Software": norm.get("ssh_server_software"),
            "HASSH Server":    norm.get("ssh_server_hassh"),
        }
    else:
        software = {
            "Client Software": norm.get("ssh_client_software"),
            "HASSH":           norm.get("ssh_client_hassh"),
        }

    net = network_iocs(norm, ctx)
    iocs = prune({
        "Suspicious IP": net["Suspicious IP"],
        "Suspicious Host": net["Suspicious Host"],
        **software,
        "GeoIP Country": net["GeoIP Country"],
        "GeoIP City":    net["GeoIP City"],
        "Community ID":  net["Community ID"],
    })

    return {"key_details": key_details, "iocs": iocs}
