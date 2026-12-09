"""Load Suricata EVE JSON (NDJSON) from a file path or stdin.

Supports these input shapes:
  - Native EVE NDJSON (one JSON object per line from /var/log/suricata/eve.json)
  - Elasticsearch search hit  ({"_index":..., "_source":{...}, "fields":{...}}),
    including Kibana security alerts and Filebeat documents in ECS field names
  - A whole Elasticsearch search response ({"hits": {"hits": [...]}})
  - JSON array of any of the above (e.g. copy-pasted from Kibana export)

An ES hit normally carries the untouched EVE JSON as a string in fields.message.
When that is missing or unparseable the event is rebuilt from the flat, dotted
ES field names instead, so a truncated export still yields a usable alert.

Any of these may be gzip-compressed, as a rotated eve.json.1.gz is. That is
detected from the content rather than the file name, on files and on stdin.
"""
import glob
import gzip
import io
import itertools
import json
import re
import sys
import zlib
from pathlib import Path
from typing import Iterator

# A pretty-printed event or a Kibana export is bounded by what a browser or an
# editor produced. Past this size the file is a production log, and a single
# unparseable line at the head must not turn a streaming read into a full slurp.
MAX_BLOB_BYTES = 64 * 1024 * 1024

# utf-8-sig transparently strips a UTF-8 BOM, which Windows editors and Excel
# exports leave in front of otherwise valid JSON; without it the BOM lands in
# the first token and nothing parses. errors="replace" keeps one corrupt byte
# in a rotated log from aborting the whole run with a UnicodeDecodeError.
ENCODING = "utf-8-sig"
ERRORS = "replace"

GZIP_MAGIC = b"\x1f\x8b"

# What a damaged gzip stream raises part-way through a read. EOFError is the
# common one: a rotated log whose compression was interrupted, or a copy that
# was cut short.
_DECOMPRESS_ERRORS = (EOFError, zlib.error, gzip.BadGzipFile)

# What json.loads raises on input it cannot parse. Nesting deeper than the
# parser's stack allows ("[[[[..." a few thousand deep) is RecursionError
# rather than a decode error, and is just as malformed.
_PARSE_ERRORS = (json.JSONDecodeError, RecursionError)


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
    """Yield native EVE dicts from any supported wrapper format.

    Arrays are flattened with an explicit stack rather than by recursion, so
    a hostile "[[[[...]]]]" that the JSON parser accepted cannot then exhaust
    Python's own recursion limit here.
    """
    stack = [iter([raw])]
    while stack:
        for item in stack[-1]:
            if isinstance(item, list):
                stack.append(iter(item))
                break
            yield from _unwrap(item)
        else:
            stack.pop()


def _expand_dotted(value):
    """Return *value* with literal dotted keys merged into nested dicts.

    An Elasticsearch ``_source`` may mix the two spellings in one document. A
    Kibana security alert stores ``{"event": {...}, "event.kind": "signal",
    "kibana.alert.original_time": "..."}``, and normalize.py navigates only
    the nested form. Nested keys are placed first and are never overwritten,
    so a dotted key only fills in what the nested structure lacks.
    """
    if isinstance(value, list):
        return [_expand_dotted(item) for item in value]
    if not isinstance(value, dict):
        return value

    nested: dict = {}
    dotted = []
    for key, item in value.items():
        if isinstance(key, str) and "." in key:
            dotted.append((key, item))
        else:
            nested[key] = _expand_dotted(item)

    for key, item in sorted(dotted, key=lambda pair: pair[0].count(".")):
        *parents, leaf = key.split(".")
        cursor = nested
        for part in parents:
            child = cursor.setdefault(part, {})
            if not isinstance(child, dict):
                cursor = None  # a scalar already occupies this path
                break
            cursor = child
        if cursor is None or leaf in cursor:
            continue
        cursor[leaf] = _expand_dotted(item)
    return nested


def _eve_from_message(message):
    """The EVE event carried as a JSON string in a ``message`` field, if any.

    Filebeat's Suricata module keeps the untouched EVE line there. Other
    sources put prose in ``message`` (UniFi: "A network intrusion attempt
    from ..."), which is not an event and must fall through.
    """
    if isinstance(message, list):
        message = message[0] if message else None
    if not isinstance(message, str):
        return None
    try:
        parsed = json.loads(message)
    except _PARSE_ERRORS:
        return None
    # Every EVE record has an event_type; any other JSON an application logged
    # into message is not one, and the stored document is the better source.
    if isinstance(parsed, dict) and "event_type" in parsed:
        return parsed
    return None


def _unwrap(raw) -> Iterator[dict]:
    """Yield the native EVE dict carried by one parsed value, if there is one."""
    if not isinstance(raw, dict):
        return

    # A whole Elasticsearch search response, as `curl .../_search` prints it:
    # {"took": ..., "hits": {"total": ..., "hits": [hit, hit, ...]}}.
    hits = raw.get("hits")
    if isinstance(hits, dict) and isinstance(hits.get("hits"), list):
        yield from _iter_parsed(hits["hits"])
        return

    # Elasticsearch search hit: {"_index": "...", "_source": {...}, "fields": {...}}.
    # Kibana's export puts the flattened document in fields; the search API
    # puts the document itself in _source; a Discover export has both.
    source = raw.get("_source")
    fields = raw.get("fields")
    if "_index" in raw and (isinstance(fields, dict) or isinstance(source, dict)):
        fields = fields if isinstance(fields, dict) else {}
        source = source if isinstance(source, dict) else None
        # Flattened ES fields (excluding message) let normalize.py recover GeoIP
        # enrichment added by Logstash/Elasticsearch, which lives under key names
        # that are not EVE paths.
        es_fields = {k: _scalarize(v) for k, v in fields.items() if k != "message"}

        # 1. The original EVE line, kept in message by Filebeat's Suricata module.
        eve = _eve_from_message(fields.get("message"))
        if eve is None and source is not None:
            eve = _eve_from_message(source.get("message"))
        if eve is not None:
            eve["_es_fields"] = es_fields
            yield eve
            return

        # 2. The stored document itself. For anything that is not Suricata
        # (UniFi CEF through Filebeat, a Kibana security alert) this is the
        # complete event, in Elastic Common Schema field names.
        if source is not None:
            event = _expand_dotted(source)
            event["_es_fields"] = es_fields
            yield event
            return

        # 3. Only the flattened fields: rebuild the nesting from their dotted
        # names, so a truncated export still yields signature, severity, and
        # rule metadata rather than only top-level fields.
        event = _unflatten(es_fields)
        event["_es_fields"] = es_fields
        yield event
        return

    # Native EVE JSON — yield as-is
    yield raw


def _warn_line(label, lineno, exc) -> None:
    """Report an unparseable line, naming its source: with several inputs,
    "line 3" alone does not say which file to go and look at."""
    print(f"Warning: {label}: skipping malformed JSON on line {lineno}: {exc}", file=sys.stderr)


def _iter_blob(content: str, label="stdin") -> Iterator[dict]:
    """Parse a string that may be a single JSON value or NDJSON (one object per line)."""
    content = content.strip()
    # File reads strip the BOM via utf-8-sig, but stdin does not: PowerShell
    # and several editors put one at the head of a pipe, and it would otherwise
    # land in the first token and make only the first event unparseable.
    if content.startswith("\ufeff"):
        content = content[1:].lstrip()
    if not content:
        return

    # Try parsing the whole blob as one JSON value first (handles arrays and
    # single objects, including large pastes that span multiple lines).
    try:
        yield from _iter_parsed(json.loads(content))
        return
    except _PARSE_ERRORS:
        pass

    # Fall back to NDJSON: parse line by line.
    for lineno, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            yield from _iter_parsed(json.loads(line))
        except _PARSE_ERRORS as exc:
            _warn_line(label, lineno, exc)


def _is_gzip(path: Path) -> bool:
    with path.open("rb") as handle:
        return handle.read(2) == GZIP_MAGIC


def _open_text(path: Path):
    """Open *path* for text reading, decompressing it if it is gzip."""
    if _is_gzip(path):
        return gzip.open(path, "rt", encoding=ENCODING, errors=ERRORS)
    return path.open("r", encoding=ENCODING, errors=ERRORS)


def _guarded(chunks, source) -> Iterator[str]:
    """Pass *chunks* through, stopping with a warning if decompression fails.

    A truncated .gz still holds every event before the damage, and those are
    worth more than a traceback. Plain text never raises any of these.

    A for loop rather than ``yield from``: when the consumer stops early
    (--limit), ``yield from`` would close *chunks*, and on stdin that closes
    sys.stdin.buffer underneath the caller.
    """
    try:
        for chunk in chunks:
            yield chunk
    except _DECOMPRESS_ERRORS as exc:
        print(f"Warning: {source} is truncated or corrupt, stopped reading there: {exc}",
              file=sys.stderr)


def _read_blob(path: Path) -> Iterator[dict]:
    """Read *path* whole and parse it. Used only for shapes that cannot stream."""
    with _open_text(path) as handle:
        content = "".join(_guarded(iter(lambda: handle.read(65536), ""), path))
    yield from _iter_blob(content, label=path)


def _first_non_space_char(path: Path) -> str:
    """Return the first non-whitespace character of *path*, or "" if there is none.

    Reads in small chunks so a multi-gigabyte file is never pulled into memory
    just to identify its shape.
    """
    with _open_text(path) as handle:
        for chunk in _guarded(iter(lambda: handle.read(1024), ""), path):
            stripped = chunk.lstrip()
            if stripped:
                return stripped[0]
    return ""


def _iter_ndjson(numbered_lines, label) -> Iterator[dict]:
    """Parse ``(lineno, line)`` pairs as NDJSON, warning on and skipping bad lines."""
    for lineno, line in numbered_lines:
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except _PARSE_ERRORS as exc:
            _warn_line(label, lineno, exc)
            continue
        yield from _iter_parsed(parsed)


def _iter_file(path: Path) -> Iterator[dict]:
    """Yield native EVE dicts from a file, streaming when the format allows it.

    A leading "[" means a JSON array (a Kibana export), which cannot be parsed
    incrementally without a streaming JSON parser — those are read whole, which
    is fine because exports are bounded by what a browser produced.

    Anything else is treated as NDJSON and read line by line, so a production
    /var/log/suricata/eve.json of arbitrary size uses constant memory.
    """
    if _first_non_space_char(path) == "[":
        yield from _read_blob(path)
        return

    with _open_text(path) as handle:
        lines = enumerate(_guarded(handle, path), 1)
        for lineno, line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except _PARSE_ERRORS as exc:
                # A single pretty-printed object spans many lines, and none of
                # them parse alone. Detect that on the first content line and
                # re-read as one blob rather than warning once per line.
                #
                # Only for a file small enough to be one: a truncated write at
                # the head of a multi-gigabyte eve.json looks identical here,
                # and slurping that would defeat the whole streaming design.
                # For a .gz this is the compressed size.
                if path.stat().st_size <= MAX_BLOB_BYTES:
                    yield from _read_blob(path)
                    return
                _warn_line(path, lineno, exc)
            else:
                yield from _iter_parsed(parsed)
            break
        yield from _iter_ndjson(lines, path)


def _stdin_text():
    """Return stdin as text, decompressing it if gzip arrives on the pipe.

    Reading the binary buffer rather than sys.stdin also brings the file
    read's utf-8-sig and errors="replace" to a pipe. A stream with no buffer,
    such as a test's StringIO, is already text and is used as it is.
    """
    raw = getattr(sys.stdin, "buffer", None)
    if raw is None:
        return sys.stdin
    if hasattr(raw, "peek") and raw.peek(2)[:2] == GZIP_MAGIC:
        raw = gzip.GzipFile(fileobj=raw, mode="rb")
    return io.TextIOWrapper(raw, encoding=ENCODING, errors=ERRORS)


def _iter_stdin(handle) -> Iterator[dict]:
    """Yield native EVE dicts from stdin, streaming when the format allows it.

    The shapes are the same as for a file, but stdin cannot be re-read, so a
    first line that does not parse is decided by reading ahead: if the rest of
    the input fits under MAX_BLOB_BYTES it is one pasted value, otherwise it is
    a log with a damaged head and streaming carries on after a warning.
    """
    lines = enumerate(_guarded(handle, "stdin"), 1)
    head = []
    for lineno, line in lines:
        if lineno == 1:
            # utf-8-sig strips a BOM on the buffer path, but not from a text stream.
            line = line.lstrip("\ufeff")
        head.append(line)
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("["):
            # A JSON array cannot be streamed; read the rest and parse it whole.
            yield from _iter_blob("".join(head) + "".join(rest for _, rest in lines), "stdin")
            return
        try:
            parsed = json.loads(stripped)
        except _PARSE_ERRORS as exc:
            ahead, size = [], 0
            for item in lines:
                ahead.append(item)
                size += len(item[1])
                if size > MAX_BLOB_BYTES:
                    break
            else:
                yield from _iter_blob("".join(head) + "".join(rest for _, rest in ahead), "stdin")
                return
            _warn_line("stdin", lineno, exc)
            lines = itertools.chain(ahead, lines)
        else:
            yield from _iter_parsed(parsed)
        break
    yield from _iter_ndjson(lines, "stdin")


def iter_events(source: str | None) -> Iterator[dict]:
    """Yield native EVE dicts from *source* path or stdin.

    Transparently handles native EVE NDJSON, Elasticsearch hit documents,
    and JSON arrays of either.
    """
    if source is None:
        if sys.stdin.isatty():
            print("Paste JSON below, then press Ctrl+D:", file=sys.stderr)
            # A paste has nothing to gain from streaming, and is most often one
            # pretty-printed event from Kibana: read it whole, as typed.
            yield from _iter_blob(sys.stdin.read())
            return
        # A pipe can be a multi-gigabyte log (zcat, tail -f), so it streams.
        handle = _stdin_text()
        try:
            yield from _iter_stdin(handle)
        finally:
            if handle is not sys.stdin:
                # Let go of sys.stdin.buffer without closing it.
                handle.detach()
    else:
        yield from _iter_file(Path(source))


# --- Choosing what to read ---------------------------------------------------

# What a log file is called, as opposed to everything else Suricata keeps in
# its log directory (fast.log, stats.log, suricata.log): eve.json and its
# rotations (eve.json.1, eve.json.2.gz), and .ndjson or .jsonl exports.
_LOG_NAME = re.compile(r"\.(?:nd)?jsonl?(?:\.|$)", re.IGNORECASE)
_WILDCARD = re.compile(r"[*?[]")


class InputError(ValueError):
    """A path that cannot be read. *usage* marks a mistake in the arguments
    themselves, which the CLI reports with a different exit code."""

    def __init__(self, message: str, usage: bool = False):
        super().__init__(message)
        self.usage = usage


def _readable(path: Path) -> OSError | None:
    """The error opening *path* raises, or None when it can be read."""
    try:
        path.open("rb").close()
    except OSError as exc:
        return exc
    return None


def _directory_logs(directory: Path) -> list[Path]:
    """The log files directly inside *directory*, oldest first.

    Modification time puts rotated logs back in the order they were written
    (eve.json.2.gz, eve.json.1, eve.json); gzip keeps the original file's
    time, so compressing a rotation does not reorder it. Subdirectories are
    not descended into, and an unreadable file is skipped with a warning
    rather than stopping the run: a log directory often has root-only files.
    """
    logs = []
    for entry in directory.iterdir():
        if not entry.is_file() or not _LOG_NAME.search(entry.name):
            continue
        error = _readable(entry)
        if error is not None:
            print(f"Warning: skipping {entry}: {error.strerror or error}", file=sys.stderr)
            continue
        logs.append(entry)
    return sorted(logs, key=lambda path: (path.stat().st_mtime, path.name))


def expand_inputs(paths: list[str]) -> list[str | None]:
    """Turn command-line paths into the sources to read, in reading order.

    Each item is a file, a directory (its log files, oldest first), a
    wildcard pattern (expanded here, since PowerShell does not expand them,
    when nothing has that literal name), or "-" for stdin, returned as None.
    No paths at all also means stdin. A file named twice is read once.

    Everything is checked before anything is read, so a typo in the third
    path fails the run up front instead of after two files of output.
    Raises InputError naming the first path that cannot be used.
    """
    if not paths:
        return [None]

    sources: list[str | None] = []
    seen: set = set()

    def add(path: Path) -> None:
        key = path.resolve()
        if key not in seen:
            seen.add(key)
            sources.append(str(path))

    for raw in paths:
        if raw == "-":
            if None in sources:
                raise InputError("stdin (-) can only be read once", usage=True)
            sources.append(None)
            continue

        path = Path(raw)
        if path.is_dir():
            logs = _directory_logs(path)
            if not logs:
                raise InputError(f"no JSON logs in directory: {raw}")
            for log in logs:
                add(log)
        elif path.is_file():
            error = _readable(path)
            if error is not None:
                raise InputError(f"cannot read {raw}: {error.strerror or error}")
            add(path)
        elif path.exists():
            raise InputError(f"not a file or directory: {raw}")
        elif _WILDCARD.search(raw):
            matches = sorted(Path(match) for match in glob.glob(raw) if Path(match).is_file())
            if not matches:
                raise InputError(f"no files match: {raw}")
            for match in matches:
                error = _readable(match)
                if error is not None:
                    raise InputError(f"cannot read {match}: {error.strerror or error}")
                add(match)
        else:
            raise InputError(f"file not found: {raw}")
    return sources
