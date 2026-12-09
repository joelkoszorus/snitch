# Provenance: real capture data

`honeypot-2018-eve.ndjson` is not synthesized. It is genuine Suricata output
from an internet-facing honeypot, vendored so that the test suite is checked
against data a person did not write to make the tests pass.

## Source

| | |
| --- | --- |
| Upstream project | [FrankHassanabad/suricata-sample-data](https://github.com/FrankHassanabad/suricata-sample-data) |
| Release | `v4.0.0`, asset `release.zip` (66,285,438 bytes) |
| Path inside the archive | `release/honeypot-2018/eve.json` |
| Upstream license | MIT |
| Retrieved | 2026-08-08 |

The upstream repository is MIT licensed, which is compatible with this
project's own MIT license. The file is committed unmodified and complete: at
118,685 bytes and 285 events it was already small enough that trimming it
would have cost event-type coverage for no meaningful size saving. The `.ndjson`
extension is the only change, and it reflects what the file actually is.

To reproduce:

```bash
curl -L -o release.zip \
  https://github.com/FrankHassanabad/suricata-sample-data/releases/download/v4.0.0/release.zip
unzip -p release.zip release/honeypot-2018/eve.json > honeypot-2018-eve.ndjson
```

## What it contains

285 events from 2019-01-02, captured on a single honeypot host: 254 `alert`,
15 `dns`, 14 `ssh`, 1 `fileinfo`, 1 `http`. Traffic is inbound scanning and
blocklist hits from 121 distinct source addresses against 3 destinations,
dominated by `ET DROP Dshield Block Listed Source group 1` and assorted
`ET SCAN` database and VNC port sweeps.

## Why it is worth carrying

It is old, and that is the point. It exercises shapes no other fixture does:

- **No `community_id` on any event.** The field postdates this capture. The
  corpus-wide "every event has a community_id" assertion in `test_samples.py`
  is scoped to `kibana/` for exactly this reason.
- **No `alert.metadata` at all.** No MITRE mapping, no CVE, no CISA KEV tag,
  so every enrichment field the extractor adds resolves to `None`. This is the
  sparse-alert path, on real data.
- **Naive timestamps** (`2019-01-02T03:50:09.097718`, no zone offset), which
  is the `timeutil` fallback format rather than EVE's usual `%z` form.
- **`ssh` events** from real scanners (Nmap's SSH-1 and SSH-2 host-key
  probes, libssh2) and no HASSH fingerprints, which postdate the capture. They
  run the SSH extractor's banner-only path on real data. Before that extractor
  existed they covered "the log contains types we do not handle", which the
  `stats` record in `eve/mixed_session.ndjson` covers now.
- **`payload` / `payload_printable` fields**, which nothing in the pipeline
  reads today.

## Content notes

The addresses are real and public: they were the actual scanners hitting a
real honeypot in 2019, and they are already published upstream. That realism
is the reason to vendor the file rather than invent one, and no attempt is
made to anonymize it.

`payload_printable` contains base64-encoded attacker traffic, mostly SIP
`OPTIONS` probes from `sipvicious`. Those long base64 strings can look like
secrets to a naive scanner. They are not: the file was checked for
`Authorization` headers, password fields, private keys, and AWS key IDs, and
contains none.
