# Sample corpus

Every directory here exists to hold a behavior honest. If you add a fixture,
add it to the directory whose contract it belongs to, and add the assertion
that would fail if the behavior regressed. A sample with no test attached is
just a file.

| Directory | What it holds | What it guards | Tests |
| --- | --- | --- | --- |
| `kibana/` | 12 Elasticsearch search hits exported from Kibana, as JSON arrays | The ES-hit unwrapping path: EVE recovered from `fields.message`, or rebuilt from flat dotted keys, plus Logstash GeoIP enrichment | `test_samples.py` |
| `eve/` | 8 synthesized native NDJSON files, one per event type plus a mixed session | The streaming loader and every extractor beyond `alert` | `test_eve_samples.py` |
| `ecs/` | 2 synthesized UniFi CyberSecure documents in Elastic Common Schema: a Kibana security alert as Kibana's Inspect view shows it, and a Filebeat search response holding two IDS events and a firewall line | Alerts that never were EVE: `_source` and dotted-key unwrapping, search responses, and the UniFi field mapping | `test_ecs.py`, `test_samples.py` |
| `real/` | One genuine honeypot capture, vendored under MIT | The assumptions only real data breaks: no `community_id`, no rule metadata, naive timestamps, SSH with no HASSH | `test_real_corpus.py`, `test_samples.py` |
| `malformed/` | 7 damaged or hostile inputs | That the loader degrades with a warning rather than a traceback | `test_malformed.py` |
| `large/` | 5,000 alerts, gzipped | That memory stays flat as event count grows | `test_scale.py` |

## Two kinds of data, on purpose

**Synthesized** fixtures (`eve/`, `ecs/`, `malformed/`, `large/`) are written to reach a
specific code path, so they are precise, deterministic, and easy to reason
about when a test fails. Their field names come from the Suricata EVE JSON
schema documentation.

**Real** data (`kibana/`, `real/`) is not shaped by anyone's idea of what the
parser expects, which is why it keeps finding things the synthesized fixtures
miss. `real/honeypot-2018-eve.ndjson` is third-party data; see
[PROVENANCE.md](real/PROVENANCE.md) for its source and licence.

## Conventions

- `.ndjson` means one JSON object per line, and the loader must stream it.
  `.json` means a JSON array or a single pretty-printed object, which is read
  whole. The extension is not cosmetic, and `test_eve_samples.py` asserts it.
- Addresses on the internal side are RFC 1918. Addresses on the external side
  are plausible public space, **not** the RFC 5737 documentation ranges:
  Python's `ipaddress` reports `192.0.2.0/24`, `198.51.100.0/24` and
  `203.0.113.0/24` as private, which would silently disable the direction
  inference in `extractors/_common.py` and put the victim's own address in the
  indicator list. Domains stay under `.example` and `.invalid`, which never
  resolve.
- Synthesized `community_id` values are recognisably fake (`1:synthEVE0000...`)
  so they are never mistaken for data from a real sensor.
- Keep fixtures small. Every one of these is read on every test run.
