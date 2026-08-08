# Snitch 🫢

A command-line tool for extracting and presenting structured intelligence from [Suricata](https://suricata.io/) EVE JSON logs. Designed for analysts who need to quickly pull key details and IOCs from raw event data without all the noise.

---

## Overview

Suricata's EVE JSON output is verbose. `Snitch` cuts through that verbosity and surfaces the fields that matter most for triage and reporting such as alert signatures, network context, indicators of compromise, and more in a clean, readable format.

---

## Features

- Parse Suricata EVE JSON from a file or stdin
- Extract structured **Key Details** per alert event:
  - Alert signature, signature ID (SID), category, and severity
  - Rule severity and confidence from the rule author's own metadata
  - **CISA KEV** flag - surfaced when the rule is tagged as a known-exploited vulnerability
  - CVE identifier, normalized from Suricata's `CVE_2021_41773` to `CVE-2021-41773`
  - **MITRE ATT&CK** tactic and technique, rendered as `Discovery (TA0007)`
  - Attack target and affected product
  - Time observed, network direction, the full 5-tuple, and application protocol
  - Flow byte counts in each direction - useful for spotting exfil and beaconing
- Extract **IOCs** where available (missing fields are silently skipped):
  - Suspicious IP - context-aware: source for inbound, destination for outbound; inferred from RFC1918 ranges when direction is absent
  - Protocol string (TLS SNI, DNS query name, HTTP hostname, or transport protocol)
  - URL path
  - HTTP User-Agent
  - GeoIP country and city (recovered from Elasticsearch enrichment fields when not present in native EVE)
  - Community ID - the correlation key for pivoting into Zeek, Arkime, or Elastic
- Accepts native Suricata EVE NDJSON **and** Elasticsearch/Kibana export format
- Handles single events or multi-event JSON arrays — paste directly from Kibana
- Streams NDJSON line by line, so a multi-gigabyte `/var/log/suricata/eve.json` uses constant memory
- Output as text, JSON, Markdown, or CSV
- **`--summary`** collapses repeated alerts into one row per signature/source/destination with a count and time window
- Filter by signature keyword, severity, time window, or event count

---
> This project is a work in progress. Some features may not work properly; fixes are actively being developed.

## Installation

Requires Python 3.10+. No additional dependencies.

```bash
git clone https://github.com/joelkoszorus/snitch.git
cd snitch
./install.sh
```

`install.sh` creates a symlink at `~/.local/bin/snitch`, which is in `$PATH` by default on most Linux distributions. After that, `snitch` works as a bare command from any directory.

If `~/.local/bin` is not in your PATH, the script will tell you and show the one line to add to your shell config.

### Optional: install as a package

```bash
pip install .          # standard install
pip install -e .       # editable/development install
pip install -e ".[dev]"  # editable install with pytest, for running the test suite
```

---

## Usage

```text
snitch [OPTIONS] [FILE]
```

### Examples

Parse a local EVE log file:

```bash
snitch eve.json
```

Output as JSON:

```bash
snitch eve.json --format json
```

Filter by signature keyword (case-insensitive):

```bash
snitch eve.json --sig "ET MALWARE"
```

Limit output to the first N matching events:

```bash
snitch eve.json --limit 10
```

Collapse a noisy log into one row per signature/source/destination:

```bash
snitch eve.json --summary
```

Show only the most severe alerts from the last 24 hours:

```bash
snitch eve.json --severity 1 --since 24h
```

Produce a ticket-ready Markdown block, or a spreadsheet of indicators:

```bash
snitch eve.json --format markdown
snitch eve.json --format csv > iocs.csv
```

---

## Input Format Compatibility

`snitch` transparently handles multiple input shapes:

| Format | Description | Memory |
| --- | --- | --- |
| Native EVE NDJSON | One JSON object per line from `/var/log/suricata/eve.json` | Streamed line by line - constant regardless of file size |
| Elasticsearch hit | `{"_index": ..., "fields": {...}}` - raw EVE is extracted from `fields.message`, or rebuilt from the flat dotted field names when `message` is missing or truncated | Streamed when NDJSON, buffered when wrapped in an array |
| JSON array | Array of either of the above | Read whole; a JSON array cannot be parsed incrementally |
| Pretty-printed object | A single event spanning multiple lines | Read whole |

Input shape is detected automatically from the first non-whitespace character, so no flag is
needed. Note that `--format json` and `--format csv` also hold their records in memory, since
a JSON array has to be closed and a CSV header has to cover every column - reach for
`--summary` or `--limit` when working against a very large log.

---

## Output

### Text (default)

```text
------------------------------------------------------------
[alert]  2026-03-10T04:07:43.014112+0000
------------------------------------------------------------
KEY DETAILS
  Alert Signature:       ET EXPLOIT Apache HTTP Server 2.4.49 - Path Traversal Attempt (CVE-2021-41773) M2
  Signature ID:          2034125
  Category:              Attempted Administrator Privilege Gain
  Severity:              1
  Rule Severity:         Major
  Confidence:            High
  Known Exploited:       Yes (CISA KEV)
  CVE:                   CVE-2021-41773
  MITRE Tactic:          Discovery (TA0007)
  MITRE Technique:       File And Directory Discovery (T1083)
  Affected Product:      Apache HTTP server
  Time Observed:         2026-03-10T04:07:43.014112+0000
  Network Direction:     Inbound -> Server
  Source IP:             165.245.168.176
  Source Port:           37214
  Destination IP:        10.62.0.12
  Destination Port:      80
  Protocol:              TCP
  App Protocol:          http
  Bytes To Server:       1200
  Bytes To Client:       1102

IOCs
  Suspicious IP:         165.245.168.176
  Protocol String:       107.0.29.102
  URL Path:              /cgi-bin/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/bin/sh
  User-Agent:            libredtail-http
  GeoIP Country:         United States
  Community ID:          1:LFC0bubXGpyYMMoe/rlRznSwOZI=
------------------------------------------------------------
```

Fields with no value in the source event are omitted, so a sparse alert stays short.

### Summary (`--summary`)

```text
Count  Severity  Signature ID  Signature                                                                   Source IP        Destination IP  First Seen                       Last Seen
-----  --------  ------------  --------------------------------------------------------------------------  ---------------  --------------  -------------------------------  -------------------------------
47     1         2034125       ET EXPLOIT Apache HTTP Server 2.4.49 - Path Traversal Attempt (CVE-2021-41773) M2  165.245.168.176  10.62.0.12      2026-03-10T04:07:43.014112+0000  2026-03-10T04:19:02.771233+0000
3      2         2402000       ET DROP Dshield Block Listed Source group 1                                 65.49.1.18       10.0.0.88       2026-03-11T00:49:17.014328+0000  2026-03-11T00:51:44.288910+0000
```

Rows are ordered by count, then by severity. `--summary` works with every `--format`.

### JSON (`--format json`)

```json
[
  {
    "event_type": "alert",
    "timestamp": "2026-03-10T04:07:43.014112+0000",
    "key_details": {
      "Alert Signature": "ET EXPLOIT Apache HTTP Server 2.4.49 - Path Traversal Attempt (CVE-2021-41773) M2",
      "Category": "Attempted Administrator Privilege Gain",
      "Severity": 1,
      "Rule Severity": "Major",
      "Confidence": "High",
      "Known Exploited": "Yes (CISA KEV)",
      "CVE": "CVE-2021-41773",
      "MITRE Tactic": "Discovery (TA0007)",
      "MITRE Technique": "File And Directory Discovery (T1083)",
      "Attack Target": null,
      "Affected Product": "Apache HTTP server",
      "Time Observed": "2026-03-10T04:07:43.014112+0000",
      "Network Direction": "Inbound -> Server",
      "Source IP": "165.245.168.176",
      "Source Port": 37214,
      "Destination IP": "10.62.0.12",
      "Destination Port": 80,
      "Protocol": "TCP",
      "App Protocol": "http",
      "Bytes To Server": 1200,
      "Bytes To Client": 1102
    },
    "iocs": {
      "Suspicious IP": "165.245.168.176",
      "Protocol String": "107.0.29.102",
      "URL Path": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/bin/sh",
      "User-Agent": "libredtail-http",
      "GeoIP Country": "United States",
      "Community ID": "1:LFC0bubXGpyYMMoe/rlRznSwOZI="
    }
  }
]
```

Unlike the text output, JSON keeps `null` for absent Key Details so consumers see a stable
schema. IOCs still omit missing fields entirely.

### Markdown (`--format markdown`) and CSV (`--format csv`)

Markdown emits a per-event section with Key Details and IOC tables, ready to paste into a
ticket. CSV emits one row per event with a stable header covering every field seen, which
suits a spreadsheet of indicators.

---

## CLI Reference

| Flag | Description |
| --- | --- |
| `FILE` | Path to EVE JSON log file. Omit to read from stdin. |
| `--format` | Output format: `text` (default), `json`, `markdown`, or `csv` |
| `--type TYPE` | Filter by event type. Only `alert` is supported today - other EVE types are not yet extracted, so anything else is rejected rather than silently returning nothing. |
| `--sig PATTERN` | Filter alerts by signature substring (case-insensitive) |
| `--severity N` | Show only events at or above severity N. Suricata severity is inverted, so `1` is the most severe and `--severity 2` means severities 1 and 2. |
| `--since WHEN` | Show only events at or after `WHEN` - a duration (`30m`, `24h`, `7d`, `2w`) or a timestamp (`2026-03-10`) |
| `--summary` | Collapse repeated alerts into one row per signature/source/destination, with a count and a first/last-seen window |
| `--limit N` | Show only the first N matching events |
| `--no-iocs` | Suppress the IOCs section |
| `--no-color` | Disable colored output. Color is also disabled automatically when stdout is not a TTY, or when the `NO_COLOR` environment variable is set. |

Exit codes: `0` on success, `1` when no events match or the file is missing, `2` on a usage
error such as an unparseable `--since`.

---

## Project Structure

```text
snitch/
├── snitch                    # executable entry point (no install needed)
├── install.sh                # symlinks snitch into ~/.local/bin
├── src/
│   └── snitch/
│       ├── __init__.py       # version
│       ├── cli.py            # argument parsing and pipeline orchestration
│       ├── loader.py         # EVE JSON reader - streams NDJSON, handles ES and array formats
│       ├── normalize.py      # field normalization across EVE variants
│       ├── formatter.py      # text, JSON, Markdown, and CSV rendering
│       ├── summary.py        # alert deduplication and aggregation
│       ├── timeutil.py       # timestamp parsing and --since resolution
│       └── extractors/
│           └── alert.py      # key details and IOC extraction for alert events
├── tests/
│   ├── samples/              # suricata export samples for testing
│   ├── test_alert_extractor.py
│   ├── test_cli.py
│   ├── test_formatter.py
│   ├── test_loader.py
│   ├── test_normalize.py
│   ├── test_samples.py       # every sample survives the full pipeline
│   ├── test_summary.py
│   └── test_timeutil.py
├── pyproject.toml
├── LICENSE
└── README.md
```

---

## CI Workflows

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| **Tests** | Push / PR to `main` | Runs the `pytest` suite on Linux and Windows against Python 3.10 (the declared minimum) and 3.13. |
| **CodeQL Analysis** | Push / PR to `main`, weekly (Mon 08:00 UTC) | Static analysis of Python source using GitHub's `security-extended` query suite. Flags injection, path traversal, insecure deserialization, and other CWEs. Results appear in the repo's Security → Code scanning tab. |
| **Gitleaks Secret Scan** | Push / PR to `main` | Scans the full git history for accidentally committed secrets — API keys, tokens, private keys, credentials — using Gitleaks' built-in ruleset (150+ detectors). Fails the check if a match is found. |

---

## License

MIT - see [LICENSE](LICENSE).

---
