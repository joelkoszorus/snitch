"""Render extracted event data as text, JSON, Markdown, or CSV.

Almost every value rendered here was chosen by whoever generated the traffic:
a User-Agent, a URL, an SSH banner, a domain. Each renderer neutralises what
that would let an attacker do to the analyst reading the output. JSON needs
nothing extra, since json.dumps already escapes control and non-ASCII
characters.
"""
import csv
import io
import json
import re


DIVIDER = "-" * 60
YELLOW  = "\033[33m"
CYAN    = "\033[36m"
BOLD    = "\033[1m"
RESET   = "\033[0m"

# C0 and C1 control characters (ESC among them), DEL, and the Unicode
# direction overrides and line separators. Printed raw, these let a log line
# recolour, retitle, or clear the analyst's terminal, forge extra output lines,
# or display an indicator in a different order from the one it is stored in.
_UNSAFE_CHARS = re.compile(
    "[\x00-\x1f\x7f-\x9f؜‎‏  ‪-‮⁦-⁩]"
)
_NAMED_ESCAPES = {"\n": r"\n", "\r": r"\r", "\t": r"\t"}


def _escape_char(match: re.Match) -> str:
    char = match.group()
    if char in _NAMED_ESCAPES:
        return _NAMED_ESCAPES[char]
    code = ord(char)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def safe_text(value) -> str:
    """*value* as a string with every unsafe character written out visibly.

    An escape sequence in a User-Agent shows up as the literal text
    ``\\x1b[2J`` rather than clearing the screen, which also keeps it on
    screen as the evidence it is.
    """
    return _UNSAFE_CHARS.sub(_escape_char, str(value))


def _label(key: str, value, color: bool, width: int = 22) -> str:
    label = f"{key}:".ljust(width)
    value = safe_text(value)
    if color:
        return f"  {CYAN}{label}{RESET} {value}"
    return f"  {label} {value}"


def render_text(index: int, event_type: str, timestamp: str,
                key_details: dict, iocs: dict,
                show_iocs: bool = True, color: bool = True,
                show_index: bool = True) -> str:
    lines = []

    timestamp = safe_text(timestamp)
    header = (
        f"EVENT #{index}  [{event_type}]  {timestamp}"
        if show_index else
        f"[{event_type}]  {timestamp}"
    )
    if color:
        lines.append(f"{BOLD}{DIVIDER}{RESET}")
        lines.append(f"{BOLD}{header}{RESET}")
        lines.append(f"{BOLD}{DIVIDER}{RESET}")
    else:
        lines.append(DIVIDER)
        lines.append(header)
        lines.append(DIVIDER)

    # --fields can trim a section to nothing; its heading goes with it.
    details = {k: v for k, v in key_details.items() if v is not None}
    if details:
        if color:
            lines.append(f"{YELLOW}KEY DETAILS{RESET}")
        else:
            lines.append("KEY DETAILS")
        for key, val in details.items():
            lines.append(_label(key, val, color))

    if show_iocs and iocs:
        if details:
            lines.append("")
        if color:
            lines.append(f"{YELLOW}IOCs{RESET}")
        else:
            lines.append("IOCs")
        for key, val in iocs.items():
            if val is not None:
                lines.append(_label(key, val, color))

    lines.append(DIVIDER)
    return "\n".join(lines)


def render_json(records: list[dict]) -> str:
    return json.dumps(records, indent=2)


def render_ndjson_line(record: dict) -> str:
    """One record as a single compact JSON line, for jq and other line tools.

    json.dumps escapes every newline and control character inside a value, so
    an attacker-chosen string cannot split one record across two lines.
    """
    return json.dumps(record, separators=(",", ":"))


# --- Row helpers shared by the table-shaped renderers -------------------------

def flatten_record(record: dict) -> dict:
    """Flatten one extracted event into a single row of scalar columns."""
    row = {
        "Event Type": record.get("event_type"),
        "Timestamp":  record.get("timestamp"),
    }
    row.update(record.get("key_details") or {})
    row.update(record.get("iocs") or {})
    return row


def column_union(rows: list[dict]) -> list[str]:
    """Ordered union of every key across *rows*.

    Dicts preserve insertion order, so this keeps the extractor's field order
    and appends any column that only later rows carry — giving a stable header
    even when events populate different IOC fields.
    """
    columns: list[str] = []
    seen = set()
    for row in rows:
        for key in row:
            if key not in seen:
                seen.add(key)
                columns.append(key)
    return columns


# Every character that can start Markdown or HTML syntax inside a table cell.
# Unescaped, a User-Agent of "![x](https://attacker/p.png)" becomes an image
# the ticketing system fetches for every analyst who opens the ticket, "<img>"
# becomes HTML, and "a_b_c" renders as "abc" with the b in italics, which
# corrupts an indicator copied back out of the rendered ticket.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|!~&])")


def _md_cell(value) -> str:
    """Escape a value for a Markdown table cell, so it renders as plain text."""
    if value is None:
        return ""
    return _MD_SPECIAL.sub(r"\\\1", safe_text(value))


# Spreadsheets treat a cell beginning with one of these as a formula, so a
# User-Agent of '=HYPERLINK("https://attacker", "click")' would run when the
# CSV is opened. A leading apostrophe makes it text, as OWASP recommends. Tab
# and carriage return are on OWASP's list too, but safe_text has already
# written those out as visible escapes.
_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _csv_cell(value):
    """Make a string value safe to open in a spreadsheet. Numbers are left alone."""
    if not isinstance(value, str):
        return value
    text = safe_text(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def render_table_markdown(rows: list[dict], columns: list[str] | None = None) -> str:
    """Render rows as a single GitHub-flavored Markdown table."""
    if not rows:
        return "_No matching events._"
    columns = columns or column_union(rows)
    lines = [
        "| " + " | ".join(columns) + " |",
        "| " + " | ".join("---" for _ in columns) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_md_cell(row.get(c)) for c in columns) + " |")
    return "\n".join(lines)


def render_table_text(rows: list[dict], columns: list[str] | None = None,
                      color: bool = False) -> str:
    """Render rows as an aligned plain-text table (used by --summary)."""
    if not rows:
        return "No matching events."
    columns = columns or column_union(rows)
    cells = [[("" if row.get(c) is None else safe_text(row.get(c))) for c in columns] for row in rows]
    widths = [
        max(len(col), *(len(row[i]) for row in cells)) if cells else len(col)
        for i, col in enumerate(columns)
    ]

    header = "  ".join(col.ljust(widths[i]) for i, col in enumerate(columns)).rstrip()
    rule = "  ".join("-" * widths[i] for i in range(len(columns)))
    lines = [f"{BOLD}{header}{RESET}" if color else header, rule]
    for row in cells:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(columns))).rstrip())
    return "\n".join(lines)


def render_csv(rows: list[dict], columns: list[str] | None = None) -> str:
    """Render rows as CSV with a stable header.

    newline="" per the csv module's documented requirement, so quoted fields
    containing newlines survive a round trip.
    """
    columns = columns or column_union(rows)
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({c: _csv_cell(row.get(c)) for c in columns})
    return buffer.getvalue().rstrip("\n")


def render_markdown(records: list[dict], show_iocs: bool = True) -> str:
    """Render events as per-event Markdown sections, ready to paste into a ticket."""
    if not records:
        return "_No matching events._"

    blocks = []
    multiple = len(records) > 1
    for index, record in enumerate(records, 1):
        heading = f"Event {index}" if multiple else "Event"
        timestamp = record.get("timestamp") or "unknown"
        # ASCII only: output may be redirected to a stream with a narrow
        # encoding, and a stray em dash is a needless UnicodeEncodeError.
        blocks.append(f"### {heading} - `{record.get('event_type')}` @ {_md_cell(timestamp)}")

        details = {k: v for k, v in (record.get("key_details") or {}).items() if v is not None}
        if details:
            blocks.append("**Key Details**\n")
            blocks.append(render_table_markdown(
                [{"Field": k, "Value": v} for k, v in details.items()],
                columns=["Field", "Value"],
            ))

        iocs = {k: v for k, v in (record.get("iocs") or {}).items() if v is not None}
        if show_iocs and iocs:
            blocks.append("\n**IOCs**\n")
            blocks.append(render_table_markdown(
                [{"Indicator": k, "Value": v} for k, v in iocs.items()],
                columns=["Indicator", "Value"],
            ))
        blocks.append("")
    return "\n".join(blocks).rstrip() + "\n"
