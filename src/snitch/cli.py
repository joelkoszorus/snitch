"""Command-line interface for snitch."""
import argparse
import errno
import os
import sys

from snitch import __version__


def _positive_int(text: str) -> int:
    """argparse type for --limit and --severity, both of which start at 1.

    --limit is a count of events, and Suricata severity 1 is the most severe.
    0 or a negative number would otherwise reach the filter loop and end in a
    "No matching events" that blames the log rather than the flag.
    """
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid int value: {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {value}")
    return value


def _field_names(text: str) -> list[str]:
    """argparse type for --fields: comma-separated names, each kept once."""
    names = []
    seen = set()
    for name in (part.strip() for part in text.split(",")):
        if name and name.casefold() not in seen:
            seen.add(name.casefold())
            names.append(name)
    if not names:
        raise argparse.ArgumentTypeError("needs at least one field name")
    return names


def _select_fields(section: dict, wanted: list[str], matched: set) -> dict:
    """*section* trimmed to the fields named in *wanted*, in that order.

    Names match case-insensitively; each one found is added to *matched* so
    the caller can report a name that no event carried.
    """
    by_name = {name.casefold(): name for name in section}
    picked = {}
    for name in wanted:
        actual = by_name.get(name.casefold())
        if actual is not None:
            picked[actual] = section[actual]
            matched.add(name.casefold())
    return picked


def _list_values(name: str, value) -> list[str]:
    """The separate values one IOC holds, for --list.

    The DNS extractor joins every address a query resolved to into one
    "a, b" string; a list wants each address on a line of its own.
    """
    if name == "Resolved Address":
        return [part for part in str(value).split(", ") if part]
    return [str(value)]


def build_parser() -> argparse.ArgumentParser:
    # Imported here rather than at module scope to keep importing snitch.cli
    # cheap; pulling in the registry loads every extractor module.
    from snitch.extractors import EVENT_TYPES

    parser = argparse.ArgumentParser(
        prog="snitch",
        description="Extract key details and IOCs from Suricata EVE JSON logs.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="EVE JSON log files or directories, optionally gzip-compressed. "
             "A directory contributes its *.json, *.ndjson and *.jsonl files "
             "(and their rotations), oldest first. Wildcards are expanded. "
             "Omit, or give -, to read from stdin.",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--format",
        choices=["text", "json", "ndjson", "markdown", "csv"],
        default="text",
        help="Output format (default: text). ndjson writes one JSON object "
             "per line as each event is read, for piping into jq",
    )
    output.add_argument(
        "--list",
        dest="list_field",
        metavar="FIELD",
        help="Print each unique value of one IOC, such as 'Suspicious IP', "
             "Domain or 'JA3 Hash', one per line in the order first seen. "
             "The name is case-insensitive.",
    )
    parser.add_argument(
        "--type",
        dest="event_type",
        choices=EVENT_TYPES,
        default="alert",
        help="Filter by event type (default: alert). Choices: "
             + ", ".join(EVENT_TYPES),
    )
    parser.add_argument(
        "--sig",
        metavar="PATTERN",
        help="Filter alerts by signature substring (case-insensitive). "
             "Only alerts carry a signature, so this needs --type alert.",
    )
    parser.add_argument(
        "--limit",
        type=_positive_int,
        metavar="N",
        help="Show only the first N matching events",
    )
    parser.add_argument(
        "--severity",
        type=_positive_int,
        metavar="N",
        help="Show only alerts at or above severity N. Suricata severity is "
             "inverted, so 1 is the most severe and --severity 2 means 1 and 2. "
             "Only alerts carry a severity, so this needs --type alert.",
    )
    parser.add_argument(
        "--since",
        metavar="WHEN",
        help="Show only events at or after WHEN: a duration such as 30m, 24h, "
             "7d, 2w, or a timestamp such as 2026-03-10",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Collapse repeated alerts into one row per signature/source/"
             "destination with a count and time window",
    )
    parser.add_argument(
        "--fields",
        type=_field_names,
        metavar="NAMES",
        help="Show only these fields, comma-separated and case-insensitive, "
             "such as 'Alert Signature,Suspicious IP'. Event type and "
             "timestamp always stay. With --summary, name summary columns.",
    )
    parser.add_argument(
        "--no-iocs",
        action="store_true",
        help="Suppress the IOCs section",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output (also honors the NO_COLOR environment variable)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"snitch {__version__}",
    )
    return parser


def use_color(no_color_flag: bool, stream) -> bool:
    """Decide whether to emit ANSI color on *stream*.

    Color is suppressed by the --no-color flag, by the NO_COLOR convention
    (https://no-color.org — any non-empty value disables color), or when the
    stream is not an interactive terminal (e.g. piped to a file or `less`).
    """
    if no_color_flag or os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _reader_went_away(exc: OSError) -> bool:
    """True when *exc* means stdout's reader closed the pipe.

    POSIX says so with EPIPE. A native Windows pipe says EINVAL instead, which
    is what `snitch eve.json | Select-Object -First 5` produces.
    """
    if isinstance(exc, BrokenPipeError):
        return True
    return os.name == "nt" and exc.errno == errno.EINVAL


def main() -> None:
    try:
        _run()
    except OSError as exc:
        if not _reader_went_away(exc):
            raise
        # The reader went away, as `snitch eve.json | head` does on purpose.
        # Point stdout at devnull so the interpreter's final flush cannot raise
        # a second time, and exit as a successful run: the reader got what it
        # asked for.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        sys.exit(0)
    except KeyboardInterrupt:
        # Ctrl+C is how a piped `tail -f` is stopped; it is not a crash.
        sys.exit(130)


def _run() -> None:
    parser = build_parser()
    args = parser.parse_args()
    # Only alerts carry a signature or a severity, so with any other --type
    # these filters could only ever match nothing. Say so rather than report
    # an empty log.
    if args.event_type != "alert":
        for flag, value, reason in (
            ("--sig", args.sig, "matches alert signatures"),
            ("--severity", args.severity, "filters on alert severity"),
        ):
            if value is not None:
                parser.error(f"{flag} {reason} and cannot be used with "
                             f"--type {args.event_type}")
    if args.list_field is not None:
        if not args.list_field.strip():
            parser.error("--list needs the name of an IOC, such as 'Suspicious IP'")
        if args.summary:
            parser.error("--list prints IOC values and cannot be used with --summary")
        if args.no_iocs:
            parser.error("--list prints IOC values and cannot be used with --no-iocs")
        if args.fields:
            parser.error("--list already picks one field and cannot be used with --fields")

    from snitch import summary as summary_mod
    from snitch.loader import InputError, expand_inputs, iter_events
    from snitch.normalize import normalize
    from snitch.extractors import get as get_extractor
    from snitch.formatter import (
        column_union, flatten_record, render_csv, render_json, render_markdown,
        render_ndjson_line, render_table_markdown, render_table_text,
        render_text, safe_text,
    )
    from snitch.timeutil import parse_since, parse_timestamp

    # Summary rows always carry the same columns, so --fields can be checked
    # against them before anything is read.
    summary_columns = summary_mod.COLUMNS
    if args.summary and args.fields:
        matched = set()
        summary_columns = list(_select_fields(
            dict.fromkeys(summary_mod.COLUMNS), args.fields, matched))
        unknown = [n for n in args.fields if n.casefold() not in matched]
        if unknown:
            parser.error(f"--fields with --summary takes the summary columns "
                         f"({', '.join(summary_mod.COLUMNS)}); unknown: "
                         f"{', '.join(unknown)}")

    # Resolve every path before reading any, so a typo in the third one fails
    # the run up front rather than after two files of output.
    try:
        sources = expand_inputs(args.paths)
    except InputError as exc:
        if exc.usage:
            parser.error(str(exc))
        print(f"snitch: {exc}", file=sys.stderr)
        sys.exit(1)

    # Resolve --since up front so a bad value is a usage error, not an empty result.
    since_cutoff = None
    if args.since:
        try:
            since_cutoff = parse_since(args.since)
        except ValueError as exc:
            print(f"snitch: {exc}", file=sys.stderr)
            sys.exit(2)

    color = use_color(args.no_color, sys.stdout)
    show_iocs = not args.no_iocs
    target_type = args.event_type
    # argparse has already restricted --type to the registry's keys, so this
    # always resolves; looking it up once keeps it out of the per-event loop.
    extract = get_extractor(target_type)

    # Ctrl+C is how a piped `tail -f` ends, so it is a request to finish with
    # what has been read, not to throw it away. The filter loop stops cleanly,
    # whatever was collected is rendered, and the exit code still says 130.
    interrupted = False

    def matching():
        """Yield each normalized event passing the active filters."""
        nonlocal interrupted
        try:
            yield from _filtered()
        except KeyboardInterrupt:
            interrupted = True

    def _filtered():
        emitted = 0
        for raw in (raw for source in sources for raw in iter_events(source)):
            norm = normalize(raw)

            if norm.get("event_type") != target_type:
                continue

            if args.sig:
                sig = (norm.get("alert_signature") or "").lower()
                if args.sig.lower() not in sig:
                    continue

            if args.severity is not None:
                severity = norm.get("alert_severity")
                # Suricata severity is inverted: 1 is most severe.
                if not isinstance(severity, int) or severity > args.severity:
                    continue

            if since_cutoff is not None:
                observed = parse_timestamp(norm.get("timestamp"))
                if observed is None or observed < since_cutoff:
                    continue

            emitted += 1
            yield norm
            # Stop as soon as the last wanted event is out. Checking before the
            # yield instead would read on to the next match first, which scans
            # the rest of a file and blocks on a live pipe.
            if args.limit is not None and emitted >= args.limit:
                return

    # Field names vary by event type, so a --fields name that matches nothing
    # can only be reported once the events have been read.
    matched_fields = set()
    fields_seen = {}

    def extract_event(norm):
        """Extract *norm*, trimmed to --fields when it is given."""
        result = extract(norm)
        if not args.fields:
            return result
        for section in result.values():
            fields_seen.update(dict.fromkeys(section))
        return {part: _select_fields(section, args.fields, matched_fields)
                for part, section in result.items()}

    def to_record(norm):
        """The extracted record for *norm*, as every format but text carries it."""
        result = extract_event(norm)
        if not show_iocs:
            # Dropped at the source, so every format honours --no-iocs and
            # CSV keeps the Key Detail columns that share an IOC's name.
            result = {"key_details": result["key_details"]}
        return {
            "event_type": norm.get("event_type"),
            "timestamp":  norm.get("timestamp"),
            **result,
        }

    # A pipe may be a live `tail -f`, where the next event can be minutes away,
    # so streamed output is flushed per event rather than left in a buffer.
    live = None in sources and not sys.stdin.isatty()

    count = 0

    if args.list_field is not None:
        wanted = args.list_field.strip().casefold()
        listed = set()
        # Every IOC name met, in order, to suggest when FIELD matches none.
        ioc_names = {}
        for norm in matching():
            count += 1
            for name, value in extract(norm)["iocs"].items():
                ioc_names.setdefault(name, None)
                if name.casefold() != wanted:
                    continue
                for item in _list_values(name, value):
                    # safe_text writes out newlines and escapes, so a hostile
                    # value stays one line and cannot reach the terminal.
                    item = safe_text(item)
                    if item not in listed:
                        listed.add(item)
                        print(item, flush=live)
        if count and not listed and not interrupted:
            hint = f"; IOCs seen: {', '.join(ioc_names)}" if ioc_names else ""
            print(f"snitch: no matching event has an IOC named "
                  f"{args.list_field.strip()!r}{hint}", file=sys.stderr)
            sys.exit(1)
    elif args.summary:
        rows = summary_mod.summarize(matching())
        count = sum(row["Count"] for row in rows)
        rows = [{c: row[c] for c in summary_columns} for row in rows]
        if rows:
            if args.format == "json":
                print(render_json(rows))
            elif args.format == "ndjson":
                for row in rows:
                    print(render_ndjson_line(row))
            elif args.format == "csv":
                print(render_csv(rows, summary_columns))
            elif args.format == "markdown":
                print(render_table_markdown(rows, summary_columns))
            else:
                print(render_table_text(rows, summary_columns, color=color))
    elif args.format == "ndjson":
        # Each line stands alone, so nothing is held back: this streams in
        # constant memory, unlike the JSON array.
        for norm in matching():
            count += 1
            print(render_ndjson_line(to_record(norm)), flush=live)
    elif args.format in ("json", "markdown", "csv"):
        # These formats need every record before writing: a JSON array has to be
        # closed and a CSV header has to cover every column. Callers working
        # against very large logs should reach for ndjson, --limit or --summary.
        records = []
        for norm in matching():
            count += 1
            records.append(to_record(norm))
        if records:
            if args.format == "json":
                print(render_json(records))
            elif args.format == "markdown":
                print(render_markdown(records, show_iocs=show_iocs))
            else:
                rows = [flatten_record(r) for r in records]
                columns = column_union(rows)
                if args.fields:
                    # Key Details come before IOCs in a record; a CSV header
                    # follows the order the fields were asked for instead.
                    rank = {n.casefold(): i for i, n in enumerate(args.fields)}
                    columns.sort(key=lambda c: rank.get(c.casefold(), -1))
                print(render_csv(rows, columns))
    else:
        # Stream text output, holding at most one record. The only reason to
        # look ahead is to decide whether headers carry an "EVENT #n" index,
        # which is a question of "is there more than one result" — buffering
        # every record to answer it would undo the loader's streaming.
        #
        # On a live pipe nothing is held back either: every event is numbered
        # and printed (and flushed) the moment it arrives. --limit 1 can only
        # ever produce one event, so it needs neither the wait nor the number.
        single = args.limit == 1

        def emit(index, norm, result, show_index):
            print(render_text(
                index=index,
                event_type=target_type,
                timestamp=norm.get("timestamp") or "unknown",
                key_details=result["key_details"],
                iocs=result["iocs"],
                show_iocs=show_iocs,
                color=color,
                show_index=show_index,
            ), flush=live)

        pending = None
        for norm in matching():
            count += 1
            result = extract_event(norm)
            if live or single:
                emit(count, norm, result, show_index=not single)
                continue
            if count == 1:
                pending = (norm, result)
                continue
            if pending is not None:
                emit(1, *pending, show_index=True)
                pending = None
            emit(count, norm, result, show_index=True)
        if pending is not None:
            emit(1, *pending, show_index=False)

    if args.fields and not args.summary and count:
        missing = [n for n in args.fields if n.casefold() not in matched_fields]
        if missing:
            print(f"snitch: no matching event has a field named "
                  f"{', '.join(map(repr, missing))}; fields seen: "
                  f"{', '.join(fields_seen)}", file=sys.stderr)
            # Some fields were shown, so the output stands; none at all is
            # most likely a typo, and an empty result should not look fine.
            if len(missing) == len(args.fields) and not interrupted:
                sys.exit(1)

    if interrupted:
        sys.exit(130)
    if count == 0:
        print("No matching events found.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
