"""Collapse repeated events into one row per signature/source/destination.

A live eve.json is dominated by the same scanner tripping the same rule
hundreds of times. Summarising turns that into a line with a count and a time
window, which is the difference between a readable triage view and a wall of
duplicates.

Only alerts carry a signature. For the other event types the most identifying
field stands in for one, so that summarising 5,000 DNS lookups gives a row per
domain rather than collapsing the lot into a single meaningless line.
"""
import json

from snitch.timeutil import parse_timestamp

# The field that best identifies an event of each non-alert type, most
# specific first.
_DESCRIPTOR_FIELDS = {
    "dns":      ("dns_query_name",),
    "http":     ("http_hostname",),
    "tls":      ("tls_sni", "tls_subject"),
    "fileinfo": ("fileinfo_filename",),
    "anomaly":  ("anomaly_event",),
    # The client banner, so a brute force collapses to a row per tool.
    "ssh":      ("ssh_client_software",),
    "flow":     ("app_proto", "proto"),
}


def _descriptor(norm: dict) -> str | None:
    """What this event should be grouped and labelled by."""
    signature = norm.get("alert_signature")
    if signature:
        return signature

    event_type = norm.get("event_type")
    for field in _DESCRIPTOR_FIELDS.get(event_type, ()):
        value = norm.get(field)
        if value:
            return f"{event_type}: {value}"
    return event_type

# Column order for every renderer that consumes summary rows.
COLUMNS = [
    "Count",
    "Severity",
    "Signature ID",
    "Signature",
    "Source IP",
    "Destination IP",
    "First Seen",
    "Last Seen",
]


def _widen(row: dict, timestamp) -> None:
    """Stretch the row's First/Last Seen window to include *timestamp*."""
    if not timestamp:
        return
    incoming = parse_timestamp(timestamp)
    if incoming is None:
        return
    for field, keep_earlier in (("First Seen", True), ("Last Seen", False)):
        current = parse_timestamp(row.get(field))
        if current is None:
            row[field] = timestamp
        elif (incoming < current) if keep_earlier else (incoming > current):
            row[field] = timestamp


def _hashable(value):
    """*value*, or a stable string standing in for it when it cannot be a key.

    Fields are scalars in well-formed EVE, but a malformed or hand-edited event
    can carry a list or an object where an address or signature belongs, and
    grouping must not crash on it.
    """
    try:
        hash(value)
    except TypeError:
        return json.dumps(value, sort_keys=True, default=str)
    return value


def _sort_key(row: dict):
    """Most frequent first, then most severe (Suricata severity 1 is highest)."""
    severity = row.get("Severity")
    return (-row["Count"], severity if isinstance(severity, int) else 99)


def summarize(normalized_events) -> list[dict]:
    """Aggregate normalized events of any type into sorted summary rows.

    Memory is bounded by the number of distinct groups rather than the number
    of events, so this stays usable on an arbitrarily large log.
    """
    groups: dict[tuple, dict] = {}

    for norm in normalized_events:
        descriptor = _descriptor(norm)
        # A sensor that names a host may omit its address (UniFi does for
        # clients it recognises); the name then stands in, so two such hosts
        # stay two rows rather than merging under a blank address.
        source = norm.get("src_ip") or norm.get("src_hostname")
        destination = norm.get("dest_ip") or norm.get("dest_hostname")
        key = tuple(_hashable(part) for part in (
            norm.get("alert_signature_id"),
            descriptor,
            source,
            destination,
        ))
        timestamp = norm.get("timestamp")
        row = groups.get(key)
        if row is None:
            groups[key] = row = {
                "Count": 0,
                "Severity": norm.get("alert_severity"),
                "Signature ID": norm.get("alert_signature_id"),
                "Signature": descriptor,
                "Source IP": source,
                "Destination IP": destination,
                "First Seen": timestamp,
                "Last Seen": timestamp,
            }
        row["Count"] += 1
        _widen(row, timestamp)

    return sorted(groups.values(), key=_sort_key)
