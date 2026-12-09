"""Helpers shared by the per-event-type extractors.

Every extractor answers the same two questions - "what happened" (key_details)
and "what would an analyst pivot on" (iocs) - and the parts that are not
type-specific live here so the per-type modules stay short and consistent.
"""
import ipaddress

# Labels for which way the traffic crossed the network edge. They are keyed by
# Suricata's packet-direction values because, where the address ranges cannot
# tell, the packet direction is the only clue left.
DIRECTION_LABELS = {
    "to_server":  "Inbound -> Server",
    "toserver":   "Inbound -> Server",
    "to_client":  "Outbound -> Client",
    "toclient":   "Outbound -> Client",
}


def is_private(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def flatten(raw, underscore_to: str | None = None) -> str | None:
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


def labelled_id(name, ident) -> str | None:
    """Render a MITRE pair as "Discovery (TA0007)", tolerating either half missing."""
    label = flatten(name, underscore_to=" ")
    code = flatten(ident)
    if label and code:
        return f"{label} ({code})"
    return label or code


def is_kev(tags) -> bool:
    """True when the rule carries the CISA Known Exploited Vulnerabilities tag."""
    if tags is None:
        return False
    items = tags if isinstance(tags, list) else [tags]
    return any(str(tag).strip().upper() == "CISA_KEV" for tag in items)


def peer_context(norm: dict) -> dict:
    """Work out traffic direction and which peer is the interesting one.

    Suricata's ``direction`` field says which way the triggering packet was
    travelling within its flow, to the server or back to the client. It does
    not say whether the traffic entered or left the network: an internal host
    beaconing out to its C2 server is ``to_server`` exactly as an external
    scanner probing an internal one is. Taking ``to_server`` to mean inbound
    puts the infected host in the indicator slot on the commonest malware
    alert there is.

    So direction only establishes which peer is the client, and the address
    ranges decide the rest. When exactly one peer is public it is the
    indicator, whichever end of the flow it is on:
      client private + server public  -> outbound (internal host reaching out)
      client public  + server private -> inbound  (external host reaching in)

    When both are public (a sensor in front of public servers, a honeypot) or
    both private (lateral movement), the ranges cannot tell, and the client is
    the indicator: on a scan or an intrusion it is the party that started it.
    The label then comes from the packet direction, as it always has.
    """
    src, dest = norm.get("src_ip"), norm.get("dest_ip")
    packet_direction = norm.get("flow_direction")

    # Suricata 7 names the flow's client outright. Without that, a to_client
    # packet travels from the server, so its destination is the client, and
    # every other event is logged with the client as the source.
    flow_src = norm.get("flow_src_ip")
    if flow_src is not None and flow_src in (src, dest):
        client_is_src = flow_src == src
    else:
        client_is_src = packet_direction not in ("to_client", "toclient")
    client, server = (src, dest) if client_is_src else (dest, src)

    client_private, server_private = is_private(client), is_private(server)
    if client_private and not server_private:
        direction, ioc_ip = DIRECTION_LABELS["to_client"], server
    elif server_private and not client_private:
        direction, ioc_ip = DIRECTION_LABELS["to_server"], client
    else:
        direction = DIRECTION_LABELS.get(packet_direction, packet_direction)
        ioc_ip = client

    ioc_country, ioc_city = geo_for(norm, ioc_ip)
    return {
        "direction": direction,
        "ioc_ip": ioc_ip,
        "ioc_country": ioc_country,
        "ioc_city": ioc_city,
    }


DNS_PORTS = frozenset({53, 5353, 5355})


def _port(value):
    """Ports arrive as ints natively and sometimes as strings from an export."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def dns_roles(norm: dict):
    """Return ``(querying host, resolver)``, or None if this is not a DNS lookup.

    The resolver is whichever peer holds a DNS port. Suricata keeps the flow's
    orientation on answer records as well as queries, so the querying host is
    normally the source, but keying off the port also survives an export that
    flipped them.
    """
    src, dest = norm.get("src_ip"), norm.get("dest_ip")
    if _port(norm.get("dest_port")) in DNS_PORTS:
        return src, dest
    if _port(norm.get("src_port")) in DNS_PORTS:
        return dest, src
    return None


def geo_for(norm: dict, ip):
    """The GeoIP pair belonging to *ip*, whichever end of the flow it is."""
    if ip is not None:
        if ip == norm.get("src_ip"):
            return norm.get("geoip_src_country"), norm.get("geoip_src_city")
        if ip == norm.get("dest_ip"):
            return norm.get("geoip_dest_country"), norm.get("geoip_dest_city")
    return None, None


def resolver_aware(norm: dict, ctx: dict) -> dict:
    """Keep a DNS resolver out of the indicator slot.

    On an outbound lookup the destination is the resolver, which is
    infrastructure rather than an indicator: acting on it would take name
    resolution out for the whole estate and leave the infected host running.
    The host that asked is the thing to investigate, so it takes the slot.

    An inbound lookup needs no adjustment - there the querying host is the
    external party, which is already what peer_context selected.
    """
    roles = dns_roles(norm)
    if roles is None:
        return ctx
    client, resolver = roles
    if ctx["ioc_ip"] != resolver:
        return ctx
    country, city = geo_for(norm, client)
    return {**ctx, "ioc_ip": client, "ioc_country": country, "ioc_city": city}


def network_details(norm: dict, ctx: dict) -> dict:
    """The 5-tuple rows every event type shows, in one consistent order."""
    return {
        "Time Observed":     norm.get("timestamp"),
        "Network Direction": ctx["direction"],
        "Source IP":         norm.get("src_ip"),
        "Source Port":       norm.get("src_port"),
        "Destination IP":    norm.get("dest_ip"),
        "Destination Port":  norm.get("dest_port"),
        "Protocol":          norm.get("proto"),
        "App Protocol":      norm.get("app_proto"),
    }


def network_iocs(norm: dict, ctx: dict) -> dict:
    """The indicators every event type contributes, regardless of protocol."""
    return {
        "Suspicious IP": ctx["ioc_ip"],
        "GeoIP Country": ctx["ioc_country"],
        "GeoIP City":    ctx["ioc_city"],
        # Not an indicator as such, but the key analysts copy out to pivot
        # into Zeek/Arkime/Elastic for the rest of the session.
        "Community ID":  norm.get("community_id"),
    }


def prune(candidates: dict) -> dict:
    """Drop absent indicators. key_details keeps None; iocs must not show blanks."""
    return {k: v for k, v in candidates.items() if v is not None}
