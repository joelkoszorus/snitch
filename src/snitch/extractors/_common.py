"""Helpers shared by the per-event-type extractors.

Every extractor answers the same two questions - "what happened" (key_details)
and "what would an analyst pivot on" (iocs) - and the parts that are not
type-specific live here so the per-type modules stay short and consistent.
"""
import ipaddress

# Suricata's packet-direction values, as shown in the Packet Direction row.
PACKET_DIRECTION_LABELS = {
    "to_server":  "To Server",
    "toserver":   "To Server",
    "to_client":  "To Client",
    "toclient":   "To Client",
}

# Network Direction, keyed by (client is internal, server is internal): which
# way the flow crossed the network edge, or that it never crossed it.
NETWORK_DIRECTIONS = {
    (True, False):  "Outbound",
    (False, True):  "Inbound",
    (True, True):   "Internal",
    (False, False): "External",
}

# The sensor's own word for which way a flow crossed the network edge (ECS
# network.direction, UniFi's direction). It knows its interfaces, which the
# address ranges only approximate: a gateway calls traffic to an upstream
# 192.168.0.x router outgoing, though both ends are private. ECS's ingress and
# egress are relative to an interface rather than the network, so they are
# not used.
_REPORTED_DIRECTIONS = {
    "inbound":  "Inbound",
    "incoming": "Inbound",
    "outbound": "Outbound",
    "outgoing": "Outbound",
    "internal": "Internal",
    "external": "External",
}

# Carrier-grade NAT (RFC 6598). Python does not count it as private, but it is
# never on the public internet either: it is the ISP side of a home or mobile
# connection, and the whole of Tailscale's address space. Treating it as public
# would make every Tailscale peer an external indicator.
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")


def _address(ip):
    """*ip* as an ipaddress object, or None when it is missing or not an address."""
    if not ip or not isinstance(ip, str):
        return None
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        return None


def is_private(ip: str | None) -> bool:
    """True for an address that is not on the public internet.

    RFC 1918 and the other ranges Python calls private, plus the shared
    address space of carrier-grade NAT and Tailscale.
    """
    address = _address(ip)
    if address is None:
        return False
    if address.version == 4 and address in _SHARED_ADDRESS_SPACE:
        return True
    return address.is_private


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

    So the packet direction only establishes which peer is the client, and the
    address ranges decide the rest. When exactly one peer is public it is the
    indicator, whichever end of the flow it is on:
      client private + server public  -> Outbound (internal host reaching out)
      client public  + server private -> Inbound  (external host reaching in)

    When both are public (a sensor in front of public servers, a honeypot) or
    both private (lateral movement), the ranges cannot tell, and the client is
    the indicator: on a scan or an intrusion it is the party that started it.
    Those flows are labelled External and Internal. If either address is
    missing or unreadable there is no network direction to report at all.

    A sensor that records the network direction itself (ECS sources such as
    UniFi do) is believed for the label, since it knows its own interfaces.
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

    client_internal, server_internal = is_private(client), is_private(server)
    ioc_is_client = not (client_internal and not server_internal)
    ioc_ip = client if ioc_is_client else server
    # The indicator's host name, from whichever end of the flow it is on. A
    # sensor that names a host may omit its address, so this can be all
    # there is to go on.
    ioc_is_src = client_is_src if ioc_is_client else not client_is_src
    ioc_host = norm.get("src_hostname" if ioc_is_src else "dest_hostname")

    reported = norm.get("network_direction")
    if isinstance(reported, str) and reported.lower() in _REPORTED_DIRECTIONS:
        # The label follows the sensor; the indicator still follows the
        # ranges. On an outbound scan between two private networks the host
        # doing the scanning, not its target, is the one to look at.
        direction = _REPORTED_DIRECTIONS[reported.lower()]
    elif _address(client) is None or _address(server) is None:
        direction = None
    else:
        direction = NETWORK_DIRECTIONS[(client_internal, server_internal)]

    ioc_country, ioc_city = geo_for(norm, ioc_ip)
    return {
        "direction": direction,
        "packet_direction": PACKET_DIRECTION_LABELS.get(packet_direction, packet_direction),
        "ioc_ip": ioc_ip,
        "ioc_host": ioc_host,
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
        # Which way the triggering packet travelled within its flow, when the
        # sensor recorded it. An alert on a server's response is To Client.
        "Packet Direction":  ctx["packet_direction"],
        "Source IP":         norm.get("src_ip"),
        "Source Host":       norm.get("src_hostname"),
        "Source Port":       norm.get("src_port"),
        "Destination IP":    norm.get("dest_ip"),
        "Destination Host":  norm.get("dest_hostname"),
        "Destination Port":  norm.get("dest_port"),
        "Protocol":          norm.get("proto"),
        "App Protocol":      norm.get("app_proto"),
    }


def network_iocs(norm: dict, ctx: dict) -> dict:
    """The indicators every event type contributes, regardless of protocol."""
    return {
        "Suspicious IP":   ctx["ioc_ip"],
        "Suspicious Host": ctx["ioc_host"],
        "GeoIP Country": ctx["ioc_country"],
        "GeoIP City":    ctx["ioc_city"],
        # Not an indicator as such, but the key analysts copy out to pivot
        # into Zeek/Arkime/Elastic for the rest of the session.
        "Community ID":  norm.get("community_id"),
    }


def prune(candidates: dict) -> dict:
    """Drop absent indicators. key_details keeps None; iocs must not show blanks."""
    return {k: v for k, v in candidates.items() if v is not None}
