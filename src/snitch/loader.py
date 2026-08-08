"""Load Suricata EVE JSON (NDJSON) from a file path or stdin.

Supports three input shapes:
  - Native EVE NDJSON (one JSON object per line from /var/log/suricata/eve.json)
  - Elasticsearch search hit  ({"_index":..., "fields":{...}})
  - JSON array of either of the above (e.g. copy-pasted from Kibana export)

An ES hit normally carries the untouched EVE JSON as a string in fields.message.
When that is missing or unparseable the event is rebuilt from the flat, dotted
ES field names instead, so a truncated export still yields a usable alert.
"""
import json
import sys
from pathlib import Path
from typing import Iterator


def _scalarize(value):
    """Unwrap Elasticsearch's single-element list values.

    ES returns every field as a list. A one-element list is really a scalar
    field, but a longer one is genuinely multi-valued — alert.metadata.tag
    carries both a description tag and CISA_KEV — so it must survive intact.
    """
    if isinstance(value, list) and len(value) == 1:
        return value[0]
    return value


def _unflatten(fields: dict) -> dict:
    """Rebuild nested structure from Elasticsearch's literal dotted key names.

    ES stores "alert.metadata.cve" as one flat key, while normalize.py navigates
    nested dicts. Without this, an export whose fields.message is missing or
    unparseable would lose every field below the top level.

    Keys are applied shallowest-first so that when an export carries both
    "alert.signature" and "alert.signature.keyword", the scalar wins and the
    deeper key is skipped rather than clobbering it.
    """
    nested: dict = {}
    for key in sorted(fields, key=lambda k: k.count(".")):
        parts = key.split(".")
        cursor = nested
        for part in parts[:-1]:
            child = cursor.get(part)
            if child is None:
                child = cursor[part] = {}
            elif not isinstance(child, dict):
                cursor = None  # a scalar already occupies this path
                break
            cursor = child
        if cursor is None:
            continue
        leaf = parts[-1]
        if isinstance(cursor.get(leaf), dict):
            continue  # never replace a populated subtree with a scalar
        cursor[leaf] = _scalarize(fields[key])
    return nested


def _iter_parsed(raw) -> Iterator[dict]:
    """Recursively yield native EVE dicts from any supported wrapper format."""
    if isinstance(raw, list):
        for item in raw:
            yield from _iter_parsed(item)
        return

    if not isinstance(raw, dict):
        return

    # Elasticsearch search hit: {"_index": "...", "fields": {"src_ip": ["..."], ...}}
    # The complete original EVE JSON is stored as a string in fields.message[0].
    if "_index" in raw and "fields" in raw:
        fields = raw["fields"]
        # Flattened ES fields (excluding message) let normalize.py recover GeoIP
        # enrichment added by Logstash/Elasticsearch, which lives under key names
        # that are not EVE paths.
        es_fields = {k: _scalarize(v) for k, v in fields.items() if k != "message"}

        messages = fields.get("message")
        if messages and isinstance(messages, list):
            try:
                eve = json.loads(messages[0])
                eve["_es_fields"] = es_fields
                yield eve
                return
            except (json.JSONDecodeError, TypeError):
                pass

        # No usable message — rebuild the event from the flat ES fields instead.
        # Their dotted key names are reassembled into the nested shape the rest
        # of the pipeline expects, so a truncated export still yields signature,
        # severity, and rule metadata rather than only top-level fields.
        event = _unflatten(es_fields)
        event["_es_fields"] = es_fields
        yield event
        return

    # Native EVE JSON — yield as-is
    yield raw


def _iter_blob(content: str) -> Iterator[dict]:
    """Parse a string that may be a single JSON value or NDJSON (one object per line)."""
    content = content.strip()
    if not content:
        return

    # Try parsing the whole blob as one JSON value first (handles arrays and
    # single objects, including large pastes that span multiple lines).
    try:
        yield from _iter_parsed(json.loads(content))
        return
    except json.JSONDecodeError:
        pass

    # Fall back to NDJSON: parse line by line.
    for lineno, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            yield from _iter_parsed(json.loads(line))
        except json.JSONDecodeError as exc:
            print(f"Warning: skipping malformed JSON on line {lineno}: {exc}", file=sys.stderr)


def _first_non_space_char(path: Path) -> str:
    """Return the first non-whitespace character of *path*, or "" if there is none.

    Reads in small chunks so a multi-gigabyte file is never pulled into memory
    just to identify its shape.
    """
    with path.open("r", encoding="utf-8") as handle:
        while True:
            chunk = handle.read(1024)
            if not chunk:
                return ""
            stripped = chunk.lstrip()
            if stripped:
                return stripped[0]


def _iter_file(path: Path) -> Iterator[dict]:
    """Yield native EVE dicts from a file, streaming when the format allows it.

    A leading "[" means a JSON array (a Kibana export), which cannot be parsed
    incrementally without a streaming JSON parser — those are read whole, which
    is fine because exports are bounded by what a browser produced.

    Anything else is treated as NDJSON and read line by line, so a production
    /var/log/suricata/eve.json of arbitrary size uses constant memory.
    """
    if _first_non_space_char(path) == "[":
        yield from _iter_blob(path.read_text(encoding="utf-8"))
        return

    with path.open("r", encoding="utf-8") as handle:
        seen_content = False
        for lineno, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                # A single pretty-printed object spans many lines, and none of
                # them parse alone. Detect that on the first content line and
                # re-read as one blob rather than warning once per line.
                if not seen_content:
                    yield from _iter_blob(path.read_text(encoding="utf-8"))
                    return
                print(f"Warning: skipping malformed JSON on line {lineno}: {exc}", file=sys.stderr)
                seen_content = True
                continue
            seen_content = True
            yield from _iter_parsed(parsed)


def iter_events(source: str | None) -> Iterator[dict]:
    """Yield native EVE dicts from *source* path or stdin.

    Transparently handles native EVE NDJSON, Elasticsearch hit documents,
    and JSON arrays of either.
    """
    if source is None:
        if sys.stdin.isatty():
            print("Paste JSON below, then press Ctrl+D:", file=sys.stderr)
        # Read all stdin at once — avoids the ~4096-byte terminal line-buffer
        # limit that truncates large pastes when reading line by line.
        yield from _iter_blob(sys.stdin.read())
    else:
        yield from _iter_file(Path(source))
