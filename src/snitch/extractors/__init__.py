"""Per-event-type extractors, keyed by EVE event_type.

Every extractor takes a normalized event and returns
``{"key_details": {...}, "iocs": {...}}``, so the CLI can dispatch on
event_type without knowing anything about the protocol involved.
"""
from snitch.extractors import alert, anomaly, dns, fileinfo, flow, http, ssh, tls
from snitch.extractors.alert import extract as extract_alert

EXTRACTORS = {
    "alert":    alert.extract,
    "anomaly":  anomaly.extract,
    "dns":      dns.extract,
    "fileinfo": fileinfo.extract,
    "flow":     flow.extract,
    "http":     http.extract,
    "ssh":      ssh.extract,
    "tls":      tls.extract,
}

# Sorted so --help and --type choices stay in a predictable order.
EVENT_TYPES = sorted(EXTRACTORS)


def get(event_type: str):
    """Return the extractor for *event_type*, or None when it is unsupported."""
    return EXTRACTORS.get(event_type)


__all__ = ["EXTRACTORS", "EVENT_TYPES", "get", "extract_alert"]
