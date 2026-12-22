<div align="center">

# 🫢 Snitch

**Turn noisy Suricata EVE JSON into report-ready key details and IOCs.**

A zero-dependency command-line tool for security analysts who need the signal from an IDS log
without wading through the rest of it.

[![Tests](https://github.com/joelkoszorus/snitch/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/joelkoszorus/snitch/actions/workflows/tests.yml)
[![CodeQL](https://github.com/joelkoszorus/snitch/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/joelkoszorus/snitch/actions/workflows/codeql.yml)
[![Gitleaks](https://github.com/joelkoszorus/snitch/actions/workflows/gitleaks.yml/badge.svg?branch=main)](https://github.com/joelkoszorus/snitch/actions/workflows/gitleaks.yml)
<br>
[![Release](https://img.shields.io/github/v/release/joelkoszorus/snitch?label=release&color=informational)](https://github.com/joelkoszorus/snitch/releases)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Quick start](#-quick-start) •
[Features](#-features) •
[Usage](#-usage) •
[Output](#-output-formats) •
[Input](#-input-formats) •
[CLI reference](#-cli-reference) •
[Changelog](CHANGELOG.md)

</div>

---

> Snitch is a work in progress. Features and fixes are
> actively being developed. While the version is below 1.0, a minor release may change
> output that scripts depend on; the [changelog](CHANGELOG.md) marks those changes.

## 🔎 Why Snitch?

Suricata's EVE JSON output is verbose. A single alert can run to well over a hundred fields,
and some of them aren't needed when you are triaging or writing a ticket. Snitch reads the
raw events and gives back the parts that do: what fired, who talked to whom, and which
indicators are potentially worth pivoting on.

<table>
<tr>
<td width="50%" valign="top">

**What goes in**

- Suricata EVE NDJSON, straight from `/var/log/suricata/eve.json`
- Elasticsearch and Kibana exports, including whole `_search` responses
- IDS alerts in Elastic Common Schema, such as UniFi CyberSecure
- Single files, rotated `.gz` logs, whole directories, or stdin

</td>
<td width="50%" valign="top">

**What comes out**

- **Key details** per event: signature, severity, CVE, MITRE ATT&CK, 5-tuple
- **IOCs**: suspicious peer, domain, URL, User-Agent, hashes, JA3, HASSH
- **Summaries** that collapse thousands of events into a short table
- Text, JSON, NDJSON for piping into `jq`, Markdown, or CSV

</td>
</tr>
</table>

```mermaid
flowchart LR
    A["eve.json<br/>.gz rotations<br/>log directory<br/>stdin / Kibana"] --> B["Load<br/><sub>stream, unwrap ES</sub>"]
    B --> C["Normalize<br/><sub>EVE, ES, ECS</sub>"]
    C --> D["Extract<br/><sub>per event type</sub>"]
    D --> E["Filter<br/><sub>sig, severity, since</sub>"]
    E --> F["Render<br/><sub>text, JSON, MD, CSV</sub>"]
```

## 🚀 Quick start

Snitch needs Python 3.10 or newer and nothing else.

```bash
pip install snitch-ids
snitch /var/log/suricata/eve.json --summary
```

The package is named `snitch-ids`; the command it installs is `snitch`. If your Linux
distribution blocks `pip` outside a virtual environment, use `pipx install snitch-ids`.

Or run it from a clone:

```bash
git clone https://github.com/joelkoszorus/snitch.git
cd snitch
./install.sh
snitch /var/log/suricata/eve.json --summary
```

`install.sh` creates a symlink at `~/.local/bin/snitch`, which is on `$PATH` by default on most
Linux distributions. If it is not on yours, the script tells you and shows the one line to add
to your shell config.

<details>
<summary><b>Install the clone as a Python package</b></summary>

<br>

```bash
pip install .            # standard install
pip install -e .         # editable install, for development
pip install -e ".[dev]"  # editable install with pytest, for running the test suite
```

You can also run the bare `./snitch` script from the repository without installing anything.

</details>

## ✨ Features

### Alert intelligence

Every alert is split into **Key Details**, which describe what happened, and **IOCs**, which
are the values worth searching for elsewhere. Fields missing from the source event are
skipped rather than printed empty.

| Key Details | IOCs |
| --- | --- |
| Signature, signature ID (SID), category, severity | **Suspicious IP**: the external peer, whichever end it is on |
| Action: `allowed` or `blocked`, when an inline IPS recorded it | Protocol string: TLS SNI, DNS query, HTTP host, or transport |
| Rule severity and confidence from the rule author's metadata | URL path |
| **CISA KEV** flag when the rule is tagged as known-exploited | HTTP User-Agent |
| CVE, normalized from `CVE_2021_41773` to `CVE-2021-41773` | GeoIP country and city, recovered from Elasticsearch enrichment |
| **MITRE ATT&CK** tactic and technique, as `Discovery (TA0007)` | **Community ID**, for pivoting into Zeek, Arkime, or Elastic |
| Attack target and affected product | |
| Network direction: `Inbound`, `Outbound`, `Internal`, or `External` | |
| Full 5-tuple, with host names where the sensor knows them | |
| Flow byte counts each way, for spotting exfil and beaconing | |

<details>
<summary><b>How Snitch decides which IP is suspicious</b></summary>

<br>

Suricata's `direction` field only says which way the triggering packet travelled. Snitch uses
it to tell the client from the server, and then uses address ranges to decide which peer is
external. RFC 1918 space and the carrier-grade NAT range `100.64.0.0/10` (which Tailscale also
uses) count as internal.

- An outbound C2 beacon therefore names the **C2 server**, not the infected host.
- When both peers are public, or both are private, the client is reported.
- On a DNS lookup the external peer is the resolver rather than anything hostile, so the host
  that made the query is reported instead.

</details>

### Beyond alerts

Pass `--type` to read other event types. Each one has its own extractor, with the fields and
indicators that actually matter for it.

| Type | What you get |
| --- | --- |
| `dns` | Query name and type, response code, resolved addresses, and an NXDOMAIN flag that makes a DGA burst visible under `--summary`. The querying host and the resolver are named separately, so the resolver never lands in a blocklist. |
| `http` | Request line, status, content type, User-Agent, and whether the probe was actually served. |
| `tls` | SNI, version, certificate subject and issuer, and the JA3/JA3S fingerprints that survive domain and address rotation. |
| `flow` | State, age, packet and byte counts, and an egress ratio that calls out lopsided outbound transfers. |
| `fileinfo` | File name, magic, size, and the MD5/SHA256 hashes. |
| `anomaly` | Decoder, stream, and application-layer parser events. |
| `ssh` | Client and server banners, the HASSH fingerprint of each side, and a flag on any side still offering SSH-1. A brute force names the attacker's tool, and a reverse tunnel names the server it reached. |

`--type all` reads all of them at once, and `--host` narrows that to one machine.

### Built for real logs

| | |
| --- | --- |
| 📦 **Zero dependencies** | Pure Python standard library. Nothing to install beyond Python itself. |
| 🌊 **Streams large files** | NDJSON is read line by line, so a multi-gigabyte `eve.json` uses constant memory. The same holds for a rotated `eve.json.1.gz` and for a pipe such as `zcat` or `tail -f`. |
| 🗂️ **Many inputs, one log** | Several files, whole log directories, and wildcards are read as a single log, oldest first. |
| 🩹 **Survives damaged input** | Truncated lines, a syslog preamble, a UTF-8 BOM, or a corrupt byte in a rotated log produce a warning and every event that could still be read. |
| 🛡️ **Safe on hostile data** | Most values were chosen by an attacker. Terminal escape sequences are shown rather than run, Markdown and HTML render as plain text in a ticket, and a CSV cell cannot become a spreadsheet formula. |
| 📊 **Summaries** | `--summary` collapses repeated events into one row per signature, source, and destination, with a count and a time window. |
| 🎯 **Filters** | Narrow by host, signature keyword, severity, time window, or event count. |

## 🧰 Usage

```text
snitch [OPTIONS] [PATH ...]
```

#### Triage an alert log

```bash
snitch eve.json                          # every alert, as readable text
snitch eve.json --summary                # one row per signature/source/destination
snitch eve.json --severity 1 --since 24h # only the most severe alerts from the last day
snitch eve.json --sig "ET MALWARE"       # signature keyword, case-insensitive
snitch eve.json --limit 10               # the first 10 matches
```

#### Investigate a host

An alert names a machine; `--host` shows what else it did. Alerts, DNS lookups, TLS sessions,
flows, and the rest come back together, oldest first:

```bash
snitch /var/log/suricata --host 10.20.5.31 --summary     # the overview, one row per activity
snitch /var/log/suricata --host 10.20.5.31 --since 24h   # every event, in order
snitch eve.json --host 10.20.5.31 --type alert           # only its alerts
snitch eve.json --host 185.220.101.47 --format markdown  # an external peer works too
```

The host is matched at either end of an event, so a domain name seen in a DNS query or a TLS
handshake is not a match. Traffic of a type snitch cannot read, such as `smb`, is counted in
a note on stderr, so a gap in the picture is never silent.

#### Write it up

```bash
snitch eve.json --format markdown        # ticket-ready Markdown tables
snitch eve.json --format csv > iocs.csv  # a spreadsheet of indicators
snitch eve.json --format json            # one JSON array, for scripts and other tools
snitch eve.json --format ndjson          # one JSON object per line, streamed, for jq
snitch eve.json --list "Suspicious IP"   # each value of one IOC once, ready for a blocklist
snitch eve.json --format csv --fields "Alert Signature,Suspicious IP,Community ID"  # just those columns
```

#### Hunt beyond alerts

Spot a DGA burst by the domains that never resolved, or pull the JA3 fingerprints out of a
beacon:

```bash
snitch eve.json --type dns --summary
snitch eve.json --type tls --format csv > ja3.csv
```

#### Read logs where they live

Compression is detected from the content, so no flag is needed, and `-` names stdin
explicitly. A directory contributes its `eve.json` files and their rotations, oldest first,
and leaves `fast.log`, `stats.log`, and subdirectories alone.

```bash
snitch /var/log/suricata --summary
snitch /var/log/suricata/eve.json.1.gz --summary
snitch eve.json.2.gz eve.json.1 eve.json --since 7d
ssh sensor 'cat /var/log/suricata/eve.json' | snitch - --since 1h
```

Wildcards work in PowerShell too, where the shell passes them through unexpanded:

```powershell
snitch C:\suricata\log\eve.json* --type dns --summary
```

#### Query Elasticsearch directly

A `_search` response can be piped straight in:

```bash
curl -s -u "$ES_USER" "https://localhost:9200/filebeat-*/_search?size=100&q=event.kind:alert" | snitch - --summary
```

#### Pair it with jq

Snitch decides what each field means; [jq](https://jqlang.org/) is good at slicing the result.
`--format ndjson` writes one record per line as each event is read, so the two stream
together even on a multi-gigabyte log or a live `tail -f`. The record layout is the same as
`--format json`, shown [below](#-output-formats).

```bash
# Unique domains that never resolved: a DGA candidate list
snitch eve.json --type dns --format ndjson \
  | jq -r 'select(.key_details["Response Code"] == "NXDOMAIN") | .iocs.Domain' | sort -u

# A blocklist of the suspicious peers behind the most severe alerts
snitch eve.json --severity 1 --format ndjson | jq -r '.iocs["Suspicious IP"] // empty' | sort -u

# How often each client TLS fingerprint appears
snitch eve.json --type tls --format ndjson | jq -r '.iocs["JA3 Hash"] // empty' | sort | uniq -c | sort -rn

# Summary rows seen more than five times, trimmed to three fields
snitch eve.json --summary --format ndjson | jq -c 'select(.Count > 5) | {Count, Signature, "Source IP"}'

# Alerts per MITRE ATT&CK tactic
snitch eve.json --format ndjson | jq -s 'group_by(.key_details["MITRE Tactic"]) | map({tactic: .[0].key_details["MITRE Tactic"], alerts: length})'
```

## 🧾 Output formats

> [!TIP]
> Every block below is real output, and the command above it reproduces it against a file in
> [`tests/samples/`](tests/samples/). The two summary blocks show the first rows of a longer
> table; every other block is complete.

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

<details>
<summary><b>Other event types</b> (<code>--type tls</code>)</summary>

<br>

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

</details>

<details>
<summary><b>Summary</b> (<code>--summary</code>)</summary>

<br>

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

</details>

<details>
<summary><b>JSON</b> (<code>--format json</code>)</summary>

<br>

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

</details>

<details>
<summary><b>NDJSON</b> (<code>--format ndjson</code>)</summary>

<br>

The same records as `--format json`, one compact object per line instead of one array. Each
line is written as soon as its event is read, so memory stays flat however large the log is,
and a downstream tool sees each event the moment it arrives. With `--summary`, each line is
one summary row.

```bash
snitch tests/samples/eve/dns_dga.ndjson --type dns --limit 2 --format ndjson
```

```json
{"event_type":"dns","timestamp":"2026-03-11T04:00:00.000000+0000","key_details":{"Query Name":"kqjfhslwmxbvzt.example","Query Type":"A","Response Code":"NXDOMAIN","Unresolved":"Yes (NXDOMAIN)","Answer Count":null,"Resolved Address":null,"Querying Host":"10.20.5.31","DNS Server":"91.219.236.53","Time Observed":"2026-03-11T04:00:00.000000+0000","Network Direction":"Outbound","Packet Direction":null,"Source IP":"10.20.5.31","Source Host":null,"Source Port":51000,"Destination IP":"91.219.236.53","Destination Host":null,"Destination Port":53,"Protocol":"UDP","App Protocol":"dns"},"iocs":{"Domain":"kqjfhslwmxbvzt.example","Querying Host":"10.20.5.31","Community ID":"1:synthEVE0000xxxxxxxx="}}
{"event_type":"dns","timestamp":"2026-03-11T04:01:07.001117+0000","key_details":{"Query Name":"wprnvdgkxlmzqb.example","Query Type":"A","Response Code":"NXDOMAIN","Unresolved":"Yes (NXDOMAIN)","Answer Count":null,"Resolved Address":null,"Querying Host":"10.20.5.31","DNS Server":"91.219.236.53","Time Observed":"2026-03-11T04:01:07.001117+0000","Network Direction":"Outbound","Packet Direction":null,"Source IP":"10.20.5.31","Source Host":null,"Source Port":51001,"Destination IP":"91.219.236.53","Destination Host":null,"Destination Port":53,"Protocol":"UDP","App Protocol":"dns"},"iocs":{"Domain":"wprnvdgkxlmzqb.example","Querying Host":"10.20.5.31","Community ID":"1:synthEVE0001xxxxxxxx="}}
```

A newline or control character inside a value is escaped, so a hostile User-Agent cannot
split one record across two lines.

</details>

<details>
<summary><b>Markdown</b> (<code>--format markdown</code>)</summary>

<br>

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

</details>

<details>
<summary><b>CSV</b> (<code>--format csv</code>)</summary>

<br>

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

</details>

## 📥 Input formats

Input shape is detected automatically from the first non-whitespace character, so no flag is
needed. Any of these shapes may also be gzip-compressed, on a file or on stdin.

| Format | Description | Memory |
| --- | --- | --- |
| Native EVE NDJSON | One JSON object per line from `/var/log/suricata/eve.json` | Streamed line by line, constant regardless of file size |
| Elasticsearch hit | `{"_index": ..., "_source": {...}, "fields": {...}}`. Raw EVE is extracted from `message`; otherwise the stored `_source` document is read, or the event is rebuilt from the flat dotted field names in `fields` | Streamed when NDJSON, buffered when wrapped in an array |
| Search response | `{"hits": {"hits": [...]}}` as the Elasticsearch `_search` API returns it | Read whole |
| JSON array | An array of any of the above, such as a paste from Kibana | Read whole, since a JSON array cannot be parsed incrementally |
| Pretty-printed object | A single event spanning multiple lines | Read whole |

> [!TIP]
> Reach for
> `--format ndjson`, `--summary`, or `--limit` when working against a very large log.
> `--host` holds that host's events in memory to sort them, unless `--summary` is given
> without `--limit`.

<details>
<summary><b>Elastic Common Schema: UniFi and Kibana security alerts</b></summary>

<br>

An Elasticsearch document need not be Suricata EVE. An IDS event in Elastic Common Schema,
such as a UniFi CyberSecure alert that Filebeat's CEF module indexed, or a Kibana security
alert raised on one, is read as an alert:

- The signature, SID, and category come from `rule.*` or UniFi's CEF fields.
- The event time comes from `kibana.alert.original_time`, not the moment the Kibana rule ran.
- UniFi reports a risk level instead of a severity. `high`, `medium`, and `low` are read as
  Suricata severities 1, 2, and 3, which is how they line up with the rule's priority.
- Where the sensor records the network direction itself, it is believed for the label, since
  it knows its own interfaces.
- When UniFi recognises a client it sends the client's name instead of its address, and that
  name is shown as the Source Host.
- Kibana alerts from rules that are not IDS signatures, such as a new client joining, are
  left out.

</details>

<details>
<summary><b>Several files and log directories</b></summary>

<br>

Several paths are read one after another as a single log, so `--summary`, `--limit`, and
`--since` apply across all of them.

- Every path is checked before anything is read, and a missing or unreadable file stops the
  run with an error.
- In a directory, a file is picked up when its name contains `.json`, `.ndjson`, or `.jsonl`,
  so `eve.json.1` and `eve.json.2.gz` count. Files are read oldest first by modification time.
- A file inside a directory that cannot be read is skipped with a warning, since log
  directories often hold root-only files.
- Files named outright are read in the order given, and a file named twice is read once.
- Warnings about a malformed line name the file it was in.

</details>

<details>
<summary><b>Pipes and stdin</b></summary>

<br>

Piped stdin streams like a file does, so `zcat` and `tail -f` work against logs of any size.
On a pipe, text output prints each event the moment it arrives, numbered, rather than waiting
to see whether another follows, and NDJSON writes each line the same way. Ctrl+C ends the run and still prints whatever JSON, CSV,
Markdown, or `--summary` output had been collected.

Text pasted at an interactive prompt is read whole, since it is most often one pretty-printed
event copied from Kibana.

</details>

<details>
<summary><b>Damaged and unusual input</b></summary>

<br>

- A UTF-8 BOM is stripped transparently, and a byte that is not valid UTF-8 is replaced
  rather than aborting the run.
- Lines that do not parse are reported on stderr and skipped, so a log still being written
  to, or one whose first line is a syslog preamble, yields every event that survived.
- A `.gz` cut short, such as a rotation interrupted mid-compression, yields every event before
  the damage and a warning.
- Detection of a pretty-printed object applies only below 64 MB, because a truncated write at
  the head of a production log looks identical and must not turn a streaming read into a
  whole-file one.

</details>

## 📖 CLI reference

| Flag | Description |
| --- | --- |
| `PATH ...` | EVE JSON log files or directories, plain or gzip-compressed, read in turn as one log. Wildcards are expanded. Omit them, or give `-` (once), to read from stdin. |
| `--format FORMAT` | Output format: `text` (default), `json`, `ndjson`, `markdown`, or `csv`. `ndjson` writes one JSON object per line as each event is read. |
| `--list FIELD` | Print each unique value of one IOC, such as `"Suspicious IP"`, `Domain`, or `"JA3 Hash"`, one per line in the order first seen. The name is case-insensitive. Cannot be combined with `--format`, `--summary`, `--fields`, or `--no-iocs`. |
| `--host HOST` | Show only events with this IP address, or host name the sensor recorded, at either end. Covers every event type unless `--type` is given, oldest event first, and `--limit` keeps the earliest. On a pipe, events keep the order they arrive in. |
| `--type TYPE` | Event type: `alert` (default), `anomaly`, `dns`, `fileinfo`, `flow`, `http`, `ssh`, `tls`, or `all` (the default with `--host`). A type with no extractor, such as `stats` or `smb`, is rejected rather than silently returning nothing. |
| `--sig PATTERN` | Filter alerts by signature substring, case-insensitive. Alerts only. |
| `--severity N` | Show only alerts at or above severity N. Suricata severity is inverted, so `1` is the most severe and `--severity 2` means severities 1 and 2. Alerts only. |
| `--since WHEN` | Show only events at or after `WHEN`: a duration (`30m`, `24h`, `7d`, `2w`) or a timestamp (`2026-03-10`). |
| `--summary` | Collapse repeated events into one row per signature/source/destination, with a count and a first/last-seen window. |
| `--fields NAMES` | Show only these Key Details and IOCs, comma-separated and case-insensitive, in the order given. Event type and timestamp always stay. With `--summary`, name summary columns instead. A name no event carries is reported with the fields that were seen. |
| `--limit N` | Show only the first N matching events. |
| `--no-iocs` | Suppress IOCs in every format: the IOCs section in text and Markdown, the `iocs` object in JSON and NDJSON, and the IOC-only columns in CSV. |
| `--no-color` | Disable colored output. Color is also off when stdout is not a TTY or when `NO_COLOR` is set. |
| `--version` | Print the version and exit. |
| `-h`, `--help` | Show help and exit. |

### Exit codes

| Code | Meaning |
| :---: | --- |
| `0` | Success. A reader that closes the pipe early, as `head` does, still counts as success. |
| `1` | No events matched, or a path is missing or unreadable. |
| `2` | Usage error: an unparseable or out-of-range `--since`, a `--limit` or `--severity` below 1, a `--host` that is not one address or name, or `--sig` or `--severity` without alerts as the only `--type`. |
| `130` | Interrupted with Ctrl+C, after printing what had been collected. |

## 🔧 Development

```bash
pip install -e ".[dev]"
python -m pytest
```

<details>
<summary><b>Project structure</b></summary>

<br>

```text
snitch/
├── snitch                    # executable entry point (no install needed)
├── install.sh                # symlinks snitch into ~/.local/bin
├── src/
│   └── snitch/
│       ├── __init__.py       # version
│       ├── cli.py            # argument parsing and pipeline orchestration
│       ├── loader.py         # EVE JSON reader: streams NDJSON, handles ES and array formats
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
│   ├── samples/              # sample corpus, see tests/samples/README.md
│   │   ├── kibana/           # elasticsearch/kibana exports
│   │   ├── eve/              # synthesized native NDJSON, one file per event type
│   │   ├── ecs/              # synthesized UniFi alerts in ECS, from Filebeat and Kibana
│   │   ├── real/             # vendored honeypot capture (MIT, see PROVENANCE.md)
│   │   ├── malformed/        # damaged and hostile input
│   │   └── large/            # gzipped 5,000-event log for the memory tests
│   ├── test_alert_extractor.py
│   ├── test_cli.py
│   ├── test_dns_roles.py     # querying host and resolver are never confused
│   ├── test_ecs.py           # IDS alerts in Elastic Common Schema (UniFi, Kibana)
│   ├── test_eve_samples.py   # every non-alert event type extracts and renders
│   ├── test_formatter.py
│   ├── test_host.py          # one host across every event type, in time order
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

</details>

<details>
<summary><b>Sample corpus</b></summary>

<br>

`tests/samples/` is organised by the behavior each group of fixtures guards, rather than by
where the data came from:

| Directory | Holds | Guards |
| --- | --- | --- |
| `kibana/` | Elasticsearch/Kibana exports | The ES-hit unwrapping path and Logstash GeoIP enrichment |
| `eve/` | Synthesized native NDJSON, one file per event type | The streaming loader and every extractor beyond `alert` |
| `ecs/` | Synthesized UniFi IDS alerts in Elastic Common Schema: a Kibana security alert and a Filebeat search response | Alerts that never were EVE, and the `_source`, dotted-key, and search-response unwrapping |
| `real/` | A genuine honeypot capture, vendored under MIT | The assumptions only real data breaks |
| `malformed/` | Truncated, BOM-prefixed, and non-UTF-8 input | That damaged input degrades with a warning rather than a traceback |
| `large/` | 5,000 alerts, gzipped | That memory stays flat as event count grows |

The synthesized fixtures are written against the Suricata EVE JSON schema and exist to reach
a specific code path. The real data is not shaped by anyone's idea of what the parser expects,
which is why it keeps finding the things the synthesized fixtures miss: no `community_id`, no
rule metadata, naive timestamps, and SSH handshakes logged before HASSH existed.

See [tests/samples/README.md](tests/samples/README.md) for the conventions, and
[tests/samples/real/PROVENANCE.md](tests/samples/real/PROVENANCE.md) for the source and
licence of the vendored capture.

</details>

<details>
<summary><b>CI workflows</b></summary>

<br>

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| **Tests** | Push or PR to `main` | Runs the `pytest` suite on Linux and Windows against Python 3.10 (the declared minimum) and 3.13. |
| **CodeQL Analysis** | Push or PR to `main`, weekly (Mon 08:00 UTC), or manually | Static analysis of the Python source with GitHub's `security-extended` query suite. Flags injection, path traversal, insecure deserialization, and other CWEs. Results appear under Security, Code scanning. |
| **Gitleaks Secret Scan** | Push or PR to `main` | Scans the full git history for accidentally committed secrets such as API keys, tokens, private keys, and credentials, using Gitleaks' built-in ruleset. Fails the check on a match. |
| **Publish to PyPI** | Manually, from a release tag | Checks that the tag matches the version, runs the tests, then builds and uploads the package through PyPI Trusted Publishing, with no stored token. |

</details>

## 📄 License

Released under the MIT License. See [LICENSE](LICENSE).

<div align="center">
<sub><a href="#-snitch">Back to top ↑</a></sub>
</div>
