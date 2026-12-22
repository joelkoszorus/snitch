# Changelog

All notable changes to snitch are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the version is
below 1.0, a minor release may change output that scripts depend on; those
changes are listed under **Changed** and marked as such.

## [0.4.0] - 2026-12-21

### Added

- `--format ndjson`: the same records as `--format json`, one compact object
  per line, written as each event is read. It streams in constant memory and
  pipes straight into `jq`. With `--summary`, each line is one summary row.
- `--list FIELD`: each unique value of one IOC, one per line in the order
  first seen, such as `--list "Suspicious IP"` for a blocklist. The name is
  case-insensitive, and a name no event carries is reported with the IOC
  names that were seen.
- `--fields NAMES`: show only the named Key Details and IOCs, comma-separated
  and case-insensitive, in every format; CSV columns follow the order given.
  With `--summary`, it picks summary columns.
- `--host HOST`: everything one machine did, across every event type and
  oldest first. It matches an IP address, or a host name the sensor recorded,
  at either end of an event. On a pipe, events keep the order they arrive in.
- `--type all`: every event type snitch has an extractor for, in one run.
  Traffic of any other type, such as `smb`, is counted in a note on stderr.

### Changed

- The Python package is now named `snitch-ids`, since `snitch` is another
  project on PyPI. The command is still `snitch`, and so is the import. If you
  installed an earlier version with `pip`, run `pip uninstall snitch` before
  installing this one. An `install.sh` setup is not affected.

## [0.3.0] - 2026-12-08

### Added

- Several paths at once, read in turn as one log, so `--summary`, `--limit` and
  `--since` apply across all of them. A directory contributes its `eve.json`
  files and rotations (names containing `.json`, `.ndjson` or `.jsonl`), oldest
  first by modification time, without descending into subdirectories.
- Wildcards in paths are expanded by snitch itself when nothing has that literal
  name, so `eve.json*` works in PowerShell as it does in bash.
- `-` can stand among other paths to read stdin at that point.
- IDS alerts in Elastic Common Schema, not only Suricata EVE: UniFi CyberSecure
  alerts indexed by Filebeat's CEF module, and Kibana security alerts raised on
  them. UniFi's risk `high`, `medium` and `low` read as severity 1, 2 and 3.
- A whole Elasticsearch `_search` response can be read or piped in, and a hit's
  `_source` is used when its `message` is not an EVE line.
- An **Action** row (`allowed` or `blocked`) on alerts, from Suricata's
  `alert.action` or UniFi's IPS action.
- **Source Host** and **Destination Host** rows, and a **Suspicious Host** IOC,
  when the sensor names a host. UniFi sends a recognised client's name instead
  of its address; `--summary` groups by the name when there is no address.

### Changed

- Every path is checked before anything is read: a missing or unreadable file
  stops the run up front. An unreadable file found inside a directory is
  skipped with a warning instead.
- **Output change:** warnings about a malformed line name the file it was in
  (`Warning: eve.json: skipping malformed JSON on line 3: ...`).
- A directory given as a path is read rather than rejected.
- **Output change:** Network Direction follows the sensor's own
  `network.direction` (or UniFi's direction) when it records one.
- **Output change:** new Key Detail columns in CSV and keys in JSON: `Action`,
  `Source Host`, `Destination Host`.

## [0.2.0] - 2026-12-08

### Added

- Gzip-compressed input, on a file or on stdin, detected from the content rather
  than the file name, so a rotated `eve.json.1.gz` reads as it is. A `.gz` cut
  short yields every event before the damage and a warning.
- Piped stdin streams line by line, so `zcat` and `tail -f` run in constant
  memory. On a pipe, text output prints each event as soon as it arrives.
- `-` as FILE reads stdin.
- `--type ssh`: client and server banners, HASSH fingerprints, and a flag on any
  side still offering SSH-1. The suspicious peer's banner and HASSH are the IOCs,
  and `--summary` groups SSH events by client banner.
- A **Packet Direction** row (`To Server` or `To Client`) whenever Suricata
  recorded which way the triggering packet travelled. It is a new column in CSV
  and a new key in JSON.

### Changed

- **Output change:** Network Direction now reads `Inbound`, `Outbound`,
  `Internal` (both peers private) or `External` (both peers public), in place of
  `Inbound -> Server` and `Outbound -> Client`. It is decided by the address
  ranges, and is empty when either address is missing.
- **Output change:** the address range `100.64.0.0/10` (carrier-grade NAT, and
  Tailscale) counts as internal.
- **Output change:** text output on a pipe numbers every event, since more may
  follow. Files, pastes and `--limit 1` are unchanged.
- **Exit code change:** these are now usage errors that exit `2`, where they
  used to match nothing and exit `1`: `--limit` or `--severity` below 1, and
  `--sig` or `--severity` with any `--type` other than `alert`.
- Ctrl+C prints whatever JSON, CSV, Markdown or `--summary` output had been
  collected before exiting with `130`.
- Closing the pipe early, as `| head` does, exits `0` without a traceback,
  including on native Windows pipes.

### Fixed

- The Suspicious IP on an outbound alert was the infected internal host rather
  than the server it reached. Suricata's `direction` describes the packet within
  its flow, not whether traffic entered or left the network, and is now used
  only to tell the client from the server.
- GeoIP shown beside the Suspicious IP could belong to the other peer.
- `--limit` read on to the next matching event before stopping, which blocked on
  a live pipe and could scan the rest of a file.
- `--no-iocs` was ignored by JSON output, and in CSV it also dropped Key Detail
  columns that share a name with an IOC.
- An event with no timestamp showed `None` in its header.
- Crashes on hostile or damaged input: JSON nested thousands deep, an
  Elasticsearch hit whose `fields` is not an object, and `--summary` over fields
  holding a list or an object.
- An out-of-range `--since` such as `99999999d` crashed instead of being a usage
  error.
- A directory given as FILE was reported as not found, and an unreadable file
  ended in a traceback.

### Security

- Text and summary output show control characters as visible escapes, so an
  escape sequence in a User-Agent or URL cannot recolour, retitle or clear the
  analyst's terminal, and a newline cannot forge extra lines of output.
- Markdown output escapes Markdown and HTML syntax, so an attacker-chosen value
  cannot become an image, a link or HTML when the ticket is rendered.
- CSV output prefixes any cell that would start a spreadsheet formula with an
  apostrophe, so a value such as `=HYPERLINK(...)` is shown, not run.

## [0.1.0] - 2026-08-08

The state of the project before versioned releases were tracked.

- Key Details and IOCs from Suricata EVE alerts, including rule metadata: rule
  severity and confidence, CISA KEV, CVE, and MITRE ATT&CK tactic and technique.
- Extractors for `anomaly`, `dns`, `fileinfo`, `flow`, `http` and `tls` events.
- Native EVE NDJSON, streamed line by line, and Elasticsearch/Kibana exports,
  including events rebuilt from flat fields when `message` is missing.
- Text, JSON, Markdown and CSV output; `--summary`; filters by signature,
  severity, time window and event count.
- Damaged input degrades with a warning: truncated lines, a syslog preamble, a
  UTF-8 BOM, and invalid UTF-8.
