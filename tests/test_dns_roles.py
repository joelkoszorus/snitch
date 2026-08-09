"""Telling a DNS resolver apart from the host that queried it.

peer_context picks the external peer as the indicator, which is right for an
inbound attack and wrong for an outbound name lookup: there the external peer
is the resolver. These cover the role detection and the cases it must not touch.
"""
from snitch.extractors._common import dns_roles, geo_for, peer_context, resolver_aware
from snitch.extractors.dns import extract as extract_dns


def event(**over):
    base = {
        "event_type": "dns", "src_ip": "10.20.5.31", "src_port": 51000,
        "dest_ip": "9.9.9.9", "dest_port": 53, "flow_direction": None,
        "geoip_src_country": None, "geoip_src_city": None,
        "geoip_dest_country": None, "geoip_dest_city": None,
    }
    base.update(over)
    return base


# --- Role detection -----------------------------------------------------------

def test_destination_port_53_makes_the_source_the_querying_host():
    assert dns_roles(event()) == ("10.20.5.31", "9.9.9.9")


def test_source_port_53_means_the_orientation_was_flipped():
    """Some exports log the answer from the server's point of view."""
    flipped = event(src_ip="9.9.9.9", src_port=53,
                    dest_ip="10.20.5.31", dest_port=51000)
    assert dns_roles(flipped) == ("10.20.5.31", "9.9.9.9")


def test_mdns_and_llmnr_ports_count_too():
    assert dns_roles(event(dest_port=5353))[1] == "9.9.9.9"
    assert dns_roles(event(dest_port=5355))[1] == "9.9.9.9"


def test_string_ports_from_an_export_still_resolve():
    assert dns_roles(event(dest_port="53")) == ("10.20.5.31", "9.9.9.9")


def test_not_a_dns_lookup_returns_none():
    assert dns_roles(event(dest_port=443)) is None
    assert dns_roles(event(dest_port=None, src_port=None)) is None
    assert dns_roles(event(dest_port="not-a-port")) is None


# --- resolver_aware -----------------------------------------------------------

def test_outbound_lookup_swaps_the_resolver_for_the_querying_host():
    norm = event()
    before = peer_context(norm)
    assert before["ioc_ip"] == "9.9.9.9", "peer_context picks the external peer"

    after = resolver_aware(norm, before)
    assert after["ioc_ip"] == "10.20.5.31"


def test_inbound_lookup_is_left_alone():
    """Someone querying our resolver: the external party is already correct."""
    norm = event(src_ip="203.0.113.9", src_port=40000,
                 dest_ip="10.20.5.53", dest_port=53)
    ctx = peer_context(norm)
    assert resolver_aware(norm, ctx)["ioc_ip"] == ctx["ioc_ip"] == "203.0.113.9"


def test_non_dns_traffic_is_left_alone():
    norm = event(event_type="alert", dest_port=443)
    ctx = peer_context(norm)
    assert resolver_aware(norm, ctx) is ctx


def test_geo_follows_the_new_peer():
    """The resolver's GeoIP must not survive onto the host that replaced it."""
    norm = event(src_ip="203.0.113.9", src_port=40000,
                 dest_ip="198.51.100.53", dest_port=53,
                 geoip_src_country="Netherlands", geoip_src_city="Amsterdam",
                 geoip_dest_country="Germany", geoip_dest_city="Frankfurt",
                 flow_direction="to_client")
    adjusted = resolver_aware(norm, peer_context(norm))
    assert adjusted["ioc_ip"] == "203.0.113.9"
    assert adjusted["ioc_country"] == "Netherlands"
    assert adjusted["ioc_city"] == "Amsterdam"


def test_geo_for_returns_nothing_for_an_unrelated_address():
    norm = event(geoip_src_country="Ireland")
    assert geo_for(norm, "192.0.2.99") == (None, None)
    assert geo_for(norm, None) == (None, None)
    assert geo_for(norm, "10.20.5.31") == ("Ireland", None)


# --- Falling back gracefully --------------------------------------------------

def test_dns_extract_without_a_dns_port_still_names_roles():
    """DNS on a non-standard port: fall back to the flow's own orientation."""
    details = extract_dns(event(dest_port=5300))["key_details"]
    assert details["Querying Host"] == "10.20.5.31"
    assert details["DNS Server"] == "9.9.9.9"
