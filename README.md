# Snitch 🫢

A command-line tool for extracting and presenting structured intelligence from [Suricata](https://suricata.io/) EVE JSON logs. Designed for analysts who need to quickly pull key details and IOCs from raw event data without all the noise.

---

## Overview

Suricata's EVE JSON output is verbose. `Snitch` cuts through that verbosity and surfaces the fields that matter most for triage and reporting such as alert signatures, network context, indicators of compromise, and more in a clean, readable format.

---

## Features

- Parse Suricata EVE JSON from files, whole log directories, or stdin, gzip-compressed or not
- Extract structured **Key Details** per alert event:
  - Alert signature, signature ID (SID), category, and severity
  - Action - `allowed` or `blocked`, when an inline IPS recorded what it did
  - Rule severity and confidence from the rule author's own metadata
  - **CISA KEV** flag - surfaced when the rule is tagged as a known-exploited vulnerability
  - CVE identifier, normalized from Suricata's `CVE_2021_41773` to `CVE-2021-41773`
  - **MITRE ATT&CK** tactic and technique, rendered as `Discovery (TA0007)`
  - Attack target and affected product
  - Time observed, network direction (`Inbound`, `Outbound`, `Internal` between two private
    hosts, or `External` between two public ones), the packet direction Suricata recorded,
    the full 5-tuple with host names where the sensor knows them, and application protocol
  - Flow byte counts in each direction - useful for spotting exfil and beaconing
- Extract **IOCs** where available (missing fields are silently skipped):
  - Suspicious IP - the external peer, whichever end of the flow it is on. Suricata's `direction` field only says which way the triggering packet travelled, so it is used to tell the client from the server, and the address ranges decide which peer is external. RFC1918 and the carrier-grade NAT range
    `100.64.0.0/10`, which Tailscale also uses, count as internal. An outbound C2 beacon therefore names the C2 server, not the infected host. When both peers are public or both private, the client is reported. On a DNS lookup the external peer is the resolver rather than anything hostile, so the host that made the query is reported instead
  - Protocol string (TLS SNI, DNS query name, HTTP hostname, or transport protocol)
  - URL path
  - HTTP User-Agent
  - GeoIP country and city (recovered from Elasticsearch enrichment fields when not present in native EVE)
  - Community ID - the correlation key for pivoting into Zeek, Arkime, or Elastic
- Extract **beyond alerts** with `--type`, each event type getting the fields
  and indicators that actually matter for it:
  - `dns` - query name and type, response code, resolved addresses, and an
    NXDOMAIN flag that makes a DGA burst visible under `--summary`. The
    querying host and the resolver are named separately, so the resolver never
    lands in a blocklist
  - `http` - request line, status, content type, User-Agent, and whether the
    probe was actually served
  - `tls` - SNI, version, certificate subject and issuer, and the JA3/JA3S
    fingerprints that survive domain and address rotation
  - `flow` - state, age, packet and byte counts, and an egress ratio that
    calls out lopsided outbound transfers
  - `fileinfo` - file name, magic, size, and the MD5/SHA256 hashes
  - `anomaly` - decoder, stream, and application-layer parser events
  - `ssh` - client and server banners, the HASSH fingerprint of each side's
    key exchange, and a flag on any side still offering SSH-1. The suspicious
    peer's banner and HASSH become the IOCs, so a brute force names the
    attacker's tool and a reverse tunnel names the server it reached
- Accepts native Suricata EVE NDJSON **and** Elasticsearch/Kibana export format
- Reads IDS alerts that reach Elasticsearch in Elastic Common Schema rather than as EVE,
  such as UniFi CyberSecure's Suricata-based IPS sent as CEF through Filebeat, and the Kibana
  security alerts raised on them
- Handles single events or multi-event JSON arrays — paste directly from Kibana
- Streams NDJSON line by line, so a multi-gigabyte `/var/log/suricata/eve.json` uses constant memory.
  The same holds for a rotated `eve.json.1.gz` and for a pipe such as `zcat` or `tail -f`
- Survives damaged input: truncated lines, a syslog preamble, a UTF-8 BOM, or a
  corrupt byte in a rotated log all produce a warning and the events that could
  still be read
- Output as text, JSON, Markdown, or CSV
- Safe to read, paste, and open even though most values were chosen by an attacker:
  terminal escape sequences are shown rather than run, Markdown and HTML in a
  value render as plain text in a ticket, and a CSV cell cannot become a
  spreadsheet formula
- **`--summary`** collapses repeated events into one row per signature/source/destination with a count and time window. Events with no signature are grouped by their most identifying field instead, so summarising DNS gives a row per domain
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
snitch [OPTIONS] [PATH ...]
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

Look at something other than alerts. Spot a DGA burst by the domains that never
resolved, or pull the JA3 fingerprints out of a beacon:

```bash
snitch eve.json --type dns --summary
snitch eve.json --type tls --format csv > ja3.csv
```

Read a rotated log as it is, or pipe one in. Compression is detected from the
content, so no flag is needed, and `-` names stdin explicitly:

```bash
snitch /var/log/suricata/eve.json.1.gz --summary
ssh sensor 'cat /var/log/suricata/eve.json' | snitch - --since 1h
```

Give several files, or a whole log directory, and they are read as one log. A directory
contributes the `eve.json` files and their rotations, oldest first, and leaves `fast.log`,
`stats.log`, and subdirectories alone:

```bash
snitch /var/log/suricata --summary
snitch eve.json.2.gz eve.json.1 eve.json --since 7d
```

Wildcards work in PowerShell too, where the shell passes them through unexpanded:

```powershell
snitch C:\suricata\log\eve.json* --type dns --summary
```

---

## Input Format Compatibility

`snitch` transparently handles multiple input shapes:

| Format | Description | Memory |
| --- | --- | --- |
| Native EVE NDJSON | One JSON object per line from `/var/log/suricata/eve.json` | Streamed line by line - constant regardless of file size |
| Elasticsearch hit | `{"_index": ..., "_source": {...}, "fields": {...}}` - raw EVE is extracted from `message`; otherwise the stored `_source` document is read, or the event is rebuilt from the flat dotted field names in `fields` | Streamed when NDJSON, buffered when wrapped in an array |
| Search response | `{"hits": {"hits": [...]}}` as the Elasticsearch `_search` API returns it, so a query can be piped straight in | Read whole |
| JSON array | Array of any of the above | Read whole; a JSON array cannot be parsed incrementally |
| Pretty-printed object | A single event spanning multiple lines | Read whole |

Input shape is detected automatically from the first non-whitespace character, so no flag is
needed.

An Elasticsearch document need not be Suricata EVE. An IDS event in Elastic Common Schema,
such as a UniFi CyberSecure alert that Filebeat's CEF module indexed, or a Kibana security
alert raised on one, is read as an alert: the signature, SID and category come from `rule.*`
or UniFi's CEF fields, and the event time from `kibana.alert.original_time` rather than the
moment the Kibana rule ran. UniFi reports a risk level instead of a severity, and `high`,
`medium` and `low` are read as Suricata severities 1, 2 and 3, which is how they line up with
the rule's priority. Where the sensor records the network direction itself it is believed for
the label, since it knows its own interfaces. When UniFi recognises a client it sends the
client's name instead of its address, and that name is shown as the Source Host. Kibana
alerts from rules that are not IDS signatures, such as a new client joining, are left out.

```bash
curl -s -u "$ES_USER" "https://localhost:9200/filebeat-*/_search?size=100&q=event.kind:alert" | snitch - --summary
``` Any of these shapes may also be gzip-compressed, on a file or on stdin. A `.gz` cut
short, such as a rotation interrupted mid-compression, yields every event before the damage
and a warning.

Several paths are read one after another as a single log, so `--summary`, `--limit` and
`--since` apply across all of them. Every path is checked before anything is read, and a
missing or unreadable file stops the run with an error. In a directory, a file is picked up
when its name contains `.json`, `.ndjson` or `.jsonl` (so `eve.json.1` and `eve.json.2.gz`
count), the files are read oldest first by modification time, and one that cannot be read is
skipped with a warning, since log directories often hold root-only files. Files named outright
are read in the order given, a file named twice is read once, and warnings about a malformed
line name the file it was in.

Piped stdin streams like a file does, so `zcat` and `tail -f` work against logs of any size.
On a pipe, text output prints each event the moment it arrives, numbered, rather than waiting
to see whether another follows. Ctrl+C ends the run and still prints whatever JSON, CSV,
Markdown, or `--summary` output had been collected.
Text pasted at an interactive prompt is read whole, since it is most often one pretty-printed
event copied from Kibana.

 Note that `--format json` and `--format csv` also hold their records in memory, since
a JSON array has to be closed and a CSV header has to cover every column - reach for
`--summary` or `--limit` when working against a very large log.

A UTF-8 BOM is stripped transparently, and a byte that is not valid UTF-8 is replaced rather
than aborting the run. Lines that do not parse are reported on stderr and skipped, so a log
still being written to, or one whose first line is a syslog preamble, yields every event that
survived. Detection of a pretty-printed object applies only below 64 MB, because a truncated
write at the head of a production log looks identical and must not turn a streaming read into
a whole-file one.

---

## Output

Every block below is real output, and the command above it reproduces it against a file in
[tests/samples/](tests/samples/). Nothing here is illustrative. The two summary blocks show
the first rows of a longer table; every other block is complete.

### Text (default)

```bash
snitch tests/samples/kibana/alert1.json
```

```text
------------------------------------------------------------
[alert]  2026-03-10T04:07:43.014112+0000
------------------------------------------------------------
KEY DETAILS
  Alert Signature:       ET EXPLOIT Apache HTTP Server 2.4.49 - Path Traversal Attempt (CVE-2021-41773) M2
  Signature ID:          2034125
  Category:              Attempted Administrator Privilege Gain
  Severity:              1
  Action:                allowed
  Rule Severity:         Major
  Confidence:            High
  Known Exploited:       Yes (CISA KEV)
  CVE:                   CVE-2021-41773
  MITRE Tactic:          Discovery (TA0007)
  MITRE Technique:       File And Directory Discovery (T1083)
  Affected Product:      Apache HTTP server
  Time Observed:         2026-03-10T04:07:43.014112+0000
  Network Direction:     Inbound
  Packet Direction:      To Server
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

Fields with no value in the source event are omitted, so a sparse alert stays short. The
Protocol String here is a bare address because that request carried an IP in its Host header,
which is itself worth noticing.

### Other event types (`--type`)

Each event type gets the fields that matter for it rather than a generic dump. A TLS record
carries no payload, so the handshake is the whole story: the SNI names the destination and the
JA3/JA3S pair fingerprints the client and server stacks, which is what survives when a C2
rotates its domains and addresses.

```bash
snitch tests/samples/eve/tls_beacon.ndjson --type tls --limit 1
```

```text
------------------------------------------------------------
[tls]  2026-03-11T07:20:20.223400+0000
------------------------------------------------------------
KEY DETAILS
  SNI:                   cdn-update.evil.invalid
  TLS Version:           TLS 1.2
  Subject:               CN=cdn-update.evil.invalid
  Issuer:                C=US, O=Let's Encrypt, CN=R3
  JA3:                   72a589da586844d7f0818ce684948eea
  JA3S:                  f4febc55ea12b31ae17cfb7e614afda8
  Time Observed:         2026-03-11T07:20:20.223400+0000
  Network Direction:     Outbound
  Source IP:             10.20.5.31
  Source Port:           49000
  Destination IP:        185.220.101.47
  Destination Port:      443
  Protocol:              TCP
  App Protocol:          tls

IOCs
  Suspicious IP:         185.220.101.47
  Domain:                cdn-update.evil.invalid
  JA3 Hash:              72a589da586844d7f0818ce684948eea
  JA3S Hash:             f4febc55ea12b31ae17cfb7e614afda8
  TLS Subject:           CN=cdn-update.evil.invalid
  Community ID:          1:synthEVE0200xxxxxxxx=
------------------------------------------------------------
```

Note the Suspicious IP. Direction was not recorded on this event, so it was inferred from the
address ranges: an internal host reaching a public one is outbound, which makes the
destination the indicator rather than the victim.

### Summary (`--summary`)

```bash
snitch tests/samples/real/honeypot-2018-eve.ndjson --summary
```

```text
Count  Severity  Signature ID  Signature                                                                         Source IP        Destination IP  First Seen                  Last Seen
-----  --------  ------------  --------------------------------------------------------------------------------  ---------------  --------------  --------------------------  --------------------------
8      2         2010937       ET SCAN Suspicious inbound to mySQL port 3306                                     8.42.77.171      138.68.3.71     2019-01-02T03:50:09.097718  2019-01-02T05:21:25.403279
8      2         2010939       ET SCAN Suspicious inbound to PostgreSQL port 5432                                8.42.77.171      138.68.3.71     2019-01-02T03:50:10.421359  2019-01-02T05:21:25.728179
8      2         2010935       ET SCAN Suspicious inbound to MSSQL port 1433                                     8.42.77.171      138.68.3.71     2019-01-02T03:50:10.576769  2019-01-02T05:21:25.474474
8      2         2010936       ET SCAN Suspicious inbound to Oracle SQL port 1521                                8.42.77.171      138.68.3.71     2019-01-02T03:50:10.585758  2019-01-02T05:21:25.637840
7      2         2002911       ET SCAN Potential VNC Scan 5900-5920                                              8.42.77.171      138.68.3.71     2019-01-02T03:50:10.386108  2019-01-02T05:21:25.638407
```

Rows are ordered by count, then by severity. Grouping is per signature **and** source and
destination, so one host sweeping a range collapses to a row per port while a blocklist rule
tripped by a hundred different addresses stays a hundred rows, which is what tells you how
broad the scanning was.

Events with no signature are grouped by their most identifying field instead. Summarising DNS
gives a row per domain, which is what makes a DGA burst legible: one host, eight names that
never resolved.

```bash
snitch tests/samples/eve/dns_dga.ndjson --type dns --summary
```

```text
Count  Severity  Signature ID  Signature                                         Source IP   Destination IP  First Seen                       Last Seen
-----  --------  ------------  ------------------------------------------------  ----------  --------------  -------------------------------  -------------------------------
1                              dns: kqjfhslwmxbvzt.example                       10.20.5.31  91.219.236.53   2026-03-11T04:00:00.000000+0000  2026-03-11T04:00:00.000000+0000
1                              dns: wprnvdgkxlmzqb.example                       10.20.5.31  91.219.236.53   2026-03-11T04:01:07.001117+0000  2026-03-11T04:01:07.001117+0000
1                              dns: zdmxctprlkwvnh.example                       10.20.5.31  91.219.236.53   2026-03-11T04:02:14.002234+0000  2026-03-11T04:02:14.002234+0000
1                              dns: bhqvzmxkdlwrtp.example                       10.20.5.31  91.219.236.53   2026-03-11T04:03:21.003351+0000  2026-03-11T04:03:21.003351+0000
1                              dns: nrwxkqdzhmvlbp.example                       10.20.5.31  91.219.236.53   2026-03-11T04:04:28.004468+0000  2026-03-11T04:04:28.004468+0000
```

`--summary` works with every `--format`.

### JSON (`--format json`)

```bash
snitch tests/samples/eve/fileinfo_dropper.ndjson --type fileinfo --limit 1 --format json
```

```json
[
  {
    "event_type": "fileinfo",
    "timestamp": "2026-03-11T10:40:40.446800+0000",
    "key_details": {
      "File Name": "/uploads/invoice_2026.doc.exe",
      "File Magic": "PE32 executable (GUI) Intel 80386, for MS Windows",
      "File Size": 486400,
      "Transfer State": "CLOSED",
      "Stored": "Yes",
      "MD5": "d41d8cd98f00b204e9800998ecf8427e",
      "SHA256": "9f2b4c1d7e8a3f5b6c0d2e4a8b1c3d5e7f9a0b2c4d6e8f0a1b3c5d7e9f1a2b3c",
      "Time Observed": "2026-03-11T10:40:40.446800+0000",
      "Network Direction": "Inbound",
      "Packet Direction": null,
      "Source IP": "185.220.101.60",
      "Source Host": null,
      "Source Port": 45300,
      "Destination IP": "10.20.5.10",
      "Destination Host": null,
      "Destination Port": 80,
      "Protocol": "TCP",
      "App Protocol": "http"
    },
    "iocs": {
      "Suspicious IP": "185.220.101.60",
      "File Name": "/uploads/invoice_2026.doc.exe",
      "MD5": "d41d8cd98f00b204e9800998ecf8427e",
      "SHA256": "9f2b4c1d7e8a3f5b6c0d2e4a8b1c3d5e7f9a0b2c4d6e8f0a1b3c5d7e9f1a2b3c",
      "Domain": "intranet.corp.example",
      "URL Path": "/uploads/invoice_2026.doc.exe",
      "Community ID": "1:synthEVE0400xxxxxxxx="
    }
  }
]
```

Unlike the text output, JSON keeps `null` for absent Key Details so consumers see a stable
schema. IOCs still omit missing fields entirely. `fileinfo` is the one event type that yields
a hash, which is the indicator that travels furthest: it can be searched in threat intel and
on the endpoint long after the addresses have gone stale.

### Markdown (`--format markdown`)

A per-event section with Key Details and IOC tables, ready to paste into a ticket. Output is
ASCII only, so it survives any ticketing system. Characters with a meaning in Markdown or HTML
are backslash-escaped, so a User-Agent such as `![x](https://attacker/p.png)` renders as text
rather than as an image every analyst's browser fetches, and `a_b_c` stays `a_b_c` instead of
turning into italics.

```bash
snitch tests/samples/eve/dns_dga.ndjson --type dns --limit 1 --format markdown
```

```markdown
### Event - `dns` @ 2026-03-11T04:00:00.000000+0000
**Key Details**

| Field | Value |
| --- | --- |
| Query Name | kqjfhslwmxbvzt.example |
| Query Type | A |
| Response Code | NXDOMAIN |
| Unresolved | Yes (NXDOMAIN) |
| Querying Host | 10.20.5.31 |
| DNS Server | 91.219.236.53 |
| Time Observed | 2026-03-11T04:00:00.000000+0000 |
| Network Direction | Outbound |
| Source IP | 10.20.5.31 |
| Source Port | 51000 |
| Destination IP | 91.219.236.53 |
| Destination Port | 53 |
| Protocol | UDP |
| App Protocol | dns |

**IOCs**

| Indicator | Value |
| --- | --- |
| Domain | kqjfhslwmxbvzt.example |
| Querying Host | 10.20.5.31 |
| Community ID | 1:synthEVE0000xxxxxxxx= |
```

Neither peer of a DNS lookup is an indicator by itself, so this is the one event type with no
Suspicious IP. One end is a resolver and the other is the host that asked, and the roles are
named outright: the domain is the indicator, and the Querying Host is the machine to go and
look at. The same applies to an alert fired on a DNS query, where the resolver would otherwise
take the indicator slot and the infected host would appear nowhere in the IOC list.

### CSV (`--format csv`)

One row per event, with a stable header covering every field seen across the whole run, which
suits a spreadsheet of indicators. Columns absent from a given event are left empty rather
than dropped. A string that would start a spreadsheet formula (`=`, `+`, `-`, or `@`) gets a
leading apostrophe, so a User-Agent of `=HYPERLINK(...)` is shown as text rather than run when
the file is opened.

```bash
snitch tests/samples/eve/flow_exfil.ndjson --type flow --limit 2 --format csv
```

```csv
Event Type,Timestamp,Flow State,Close Reason,Age (s),Flow Start,Flow End,Packets To Server,Packets To Client,Bytes To Server,Bytes To Client,Total Bytes,Egress Ratio,Time Observed,Network Direction,Packet Direction,Source IP,Source Host,Source Port,Destination IP,Destination Host,Destination Port,Protocol,App Protocol,Suspicious IP,Community ID
flow,2026-03-11T09:00:00.335100+0000,closed,timeout,191,2026-03-11T04:00:00.000000+0000,2026-03-11T04:03:11.000000+0000,14,18,1240,8820,10060,,2026-03-11T09:00:00.335100+0000,Outbound,,10.20.5.31,,55000,185.220.101.47,,8443,TCP,,185.220.101.47,1:synthEVE0300xxxxxxxx=
flow,2026-03-11T09:01:07.336217+0000,closed,timeout,192,2026-03-11T04:01:00.000000+0000,2026-03-11T04:04:11.000000+0000,11,15,980,6402,7382,,2026-03-11T09:01:07.336217+0000,Outbound,,10.20.5.31,,55001,185.220.101.47,,443,TCP,tls,185.220.101.47,1:synthEVE0301xxxxxxxx=
```

Egress Ratio is empty on both rows above because these are ordinary sessions. It is only
filled in once a flow pushes out enough to be worth asking about, which keeps a DNS query
from being reported as a tenfold egress anomaly.

---

## CLI Reference

| Flag | Description |
| --- | --- |
| `PATH ...` | EVE JSON log files or directories, plain or gzip-compressed, read in turn as one log. Wildcards are expanded. Omit them, or give `-` (once), to read from stdin. |
| `--format` | Output format: `text` (default), `json`, `markdown`, or `csv` |
| `--type TYPE` | Filter by event type: `alert` (default), `anomaly`, `dns`, `fileinfo`, `flow`, `http`, `ssh`, or `tls`. Each has its own extractor. A type with no extractor, such as `stats` or `smb`, is rejected rather than silently returning nothing. |
| `--sig PATTERN` | Filter alerts by signature substring (case-insensitive). Only alerts carry a signature, so combining it with any other `--type` is a usage error. |
| `--severity N` | Show only alerts at or above severity N. Suricata severity is inverted, so `1` is the most severe and `--severity 2` means severities 1 and 2. N must be at least 1, and since only alerts carry a severity, combining it with any other `--type` is a usage error. |
| `--since WHEN` | Show only events at or after `WHEN` - a duration (`30m`, `24h`, `7d`, `2w`) or a timestamp (`2026-03-10`) |
| `--summary` | Collapse repeated events into one row per signature/source/destination, with a count and a first/last-seen window |
| `--limit N` | Show only the first N matching events. N must be at least 1. |
| `--no-iocs` | Suppress IOCs in every format: the IOCs section in text and Markdown, the `iocs` object in JSON, and the IOC-only columns in CSV |
| `--no-color` | Disable colored output. Color is also disabled automatically when stdout is not a TTY, or when the `NO_COLOR` environment variable is set. |

Exit codes: `0` on success, `1` when no events match or a path is missing or unreadable,
`2` on a usage error such as an unparseable or out-of-range `--since`, a `--limit` or `--severity` below 1, or `--sig` or `--severity` with a non-alert `--type`. A reader that closes the pipe early, as `head` does,
still counts as success. Ctrl+C exits with `130`, after printing what had been collected.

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
│       ├── summary.py        # event deduplication and aggregation
│       ├── timeutil.py       # timestamp parsing and --since resolution
│       └── extractors/
│           ├── __init__.py   # registry mapping event_type to its extractor
│           ├── _common.py    # direction inference and shared field helpers
│           ├── alert.py      # key details and IOC extraction, per event type
│           ├── anomaly.py
│           ├── dns.py
│           ├── fileinfo.py
│           ├── flow.py
│           ├── http.py
│           ├── ssh.py
│           └── tls.py
├── tests/
│   ├── samples/              # sample corpus - see tests/samples/README.md
│   │   ├── kibana/           # elasticsearch/kibana exports
│   │   ├── eve/              # synthesized native NDJSON, one file per event type
│   │   ├── ecs/              # synthesized UniFi alerts in ECS, from Filebeat and Kibana
│   │   ├── real/             # vendored honeypot capture (MIT, see PROVENANCE.md)
│   │   ├── malformed/        # damaged and hostile input
│   │   └── large/            # gzipped 5,000-event log for the memory tests
│   ├── test_alert_extractor.py
│   ├── test_cli.py
│   ├── test_ecs.py           # IDS alerts in Elastic Common Schema (UniFi, Kibana)
│   ├── test_eve_samples.py   # every non-alert event type extracts and renders
│   ├── test_formatter.py
│   ├── test_inputs.py        # several files, log directories, and wildcards
│   ├── test_loader.py
│   ├── test_malformed.py     # damaged input degrades, never crashes
│   ├── test_normalize.py
│   ├── test_real_corpus.py   # the assumptions only real data breaks
│   ├── test_samples.py       # every sample survives the full pipeline
│   ├── test_scale.py         # memory stays flat as event count grows
│   ├── test_summary.py
│   └── test_timeutil.py
├── pyproject.toml
├── CHANGELOG.md
├── LICENSE
└── README.md
```

---

## Sample Corpus

`tests/samples/` is organised by the behavior each group of fixtures guards,
rather than by where the data came from:

| Directory | Holds | Guards |
| --- | --- | --- |
| `kibana/` | Elasticsearch/Kibana exports | The ES-hit unwrapping path and Logstash GeoIP enrichment |
| `eve/` | Synthesized native NDJSON, one file per event type | The streaming loader and every extractor beyond `alert` |
| `ecs/` | Synthesized UniFi IDS alerts in Elastic Common Schema: a Kibana security alert and a Filebeat search response | Alerts that never were EVE, and the `_source`, dotted-key and search-response unwrapping |
| `real/` | A genuine honeypot capture, vendored under MIT | The assumptions only real data breaks |
| `malformed/` | Truncated, BOM-prefixed, and non-UTF-8 input | That damaged input degrades with a warning rather than a traceback |
| `large/` | 5,000 alerts, gzipped | That memory stays flat as event count grows |

The synthesized fixtures are written against the Suricata EVE JSON schema and
exist to reach a specific code path. The real data is not shaped by anyone's
idea of what the parser expects, which is why it keeps finding the things the
synthesized fixtures miss: no `community_id`, no rule metadata, naive
timestamps, and SSH handshakes logged before HASSH existed.

See [tests/samples/README.md](tests/samples/README.md) for the conventions, and
[tests/samples/real/PROVENANCE.md](tests/samples/real/PROVENANCE.md) for the
source and licence of the vendored capture.

---

## CI Workflows

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| **Tests** | Push / PR to `main` | Runs the `pytest` suite on Linux and Windows against Python 3.10 (the declared minimum) and 3.13. |
| **CodeQL Analysis** | Push / PR to `main`, weekly (Mon 08:00 UTC), or manually | Static analysis of Python source using GitHub's `security-extended` query suite. Flags injection, path traversal, insecure deserialization, and other CWEs. Results appear in the repo's Security → Code scanning tab. |
| **Gitleaks Secret Scan** | Push / PR to `main` | Scans the full git history for accidentally committed secrets — API keys, tokens, private keys, credentials — using Gitleaks' built-in ruleset (150+ detectors). Fails the check if a match is found. |

---

## License

MIT - see [LICENSE](LICENSE).

---
