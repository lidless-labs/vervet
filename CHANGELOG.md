# Changelog

All notable changes to Vervet are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security

- Pin GitHub Actions to release commit SHAs and limit CI tokens to read access
  for repository contents. Schedule weekly Dependabot updates for Python, npm,
  GitHub Actions, and Docker base images, with minor and patch updates grouped by ecosystem.
  Fail frontend CI on high or critical npm advisories in production
  dependencies.
- Update frontend dependencies to address npm advisories, including a move to
  React Router 7 for fixes unavailable in version 6.
- Use `regex==2026.11.15` to limit each rule regex search to 250 ms.
  Cap nested repeat expansion at 1,000 per atom and new or updated condition
  lists at 20 regex conditions per rule. Disable each pattern for the rest of
  the rule evaluation after its first timeout. Check the five-second rule budget
  between events and conditions. Results report `undecided_events` when a pattern
  times out or is disabled after a timeout, or when a budget expires mid-event.
  Each rule reports `regex_timed_out` and `budget_exhausted` separately. Evaluating
  all enabled rules has a shared 30-second budget, reports top-level
  `budget_exhausted`, and marks rules it could not start as `skipped`.
- Require an allowed Host for unkeyed API requests. Default to loopback peers
  without forwarding headers. Vite adds forwarding headers when bound outside
  loopback. The loopback-published Compose demo allows Docker bridge peers.
- Bound live-capture requests and validate interface names against discovered
  interfaces. Run interface discovery off the event loop.
- Require an API key at startup and `VERVET_LOG_ROOT` for directory ingestion in
  production, including when the environment is set to `prod`.
- Exempt known DNS and NTP servers, including IPv6 resolvers, and services
  identified by Zeek. Score port-only matches to unknown public unicast addresses.
- Validate regex patterns on rule creation, updates, and Sigma import. Run rule
  evaluation in a worker thread and match against complete field values.
  Metadata-only updates still work for stored rules whose patterns fail the new
  checks. Sigma batch import now returns 200 with the valid files imported and
  lists each rejected file under `skipped`.

### Changed
- Upgrade Recharts to 3.x.
- Migrate frontend linting to ESLint 10 flat config.
- Run frontend and MCP CI on Node 22, matching the Docker frontend stage.
- Install pytest and pytest-asyncio only when using the test requirements.
- Refresh the Python dependency pins for Python 3.12, including FastAPI,
  multipart parsing, Pydantic, Uvicorn, NumPy 2, pandas 3, dateutil 3,
  xhtml2pdf, and the test dependencies. Keep the API manifest in sync.
- Python 3.12 is now the minimum supported version, matching NumPy's floor
  and the existing container and CI runtime.
- Updated framework defaults enforce multipart field-size and header bounds.
  Oversized parts return a 400 response on upload routes.

### Performance

- Stream TShark output in a worker thread during PCAP ingest. On a synthetic
  55.6 MiB capture with TCP, UDP, and DNS traffic (about 40,000 packets),
  median ingest time fell from 8.009 s to 4.053 s and median peak API RSS fell
  from 1,446.4 MiB to 170.7 MiB. A UDP-only capture of the same size, which
  takes the flat-field path, fell from 7.960 s to 0.952 s. Median concurrent
  `/health` latency during ingest fell from about 7.8 s to about 1 ms.
- Cache threat profiles per log-store generation. With 200,000 connections,
  median repeat latency fell from 255.24 ms to 11.53 ms for the threats endpoint
  and from 256.89 ms to 9.65 ms for scoring recalculation.

### Added
- A strict `pip-audit` CI job checks both Python requirement files. No
  advisories are ignored.
- Regression coverage for multipart field and header limits on the Sigma
  batch upload route. Pin Starlette to the version used by these checks.

### Fixed
- Tailwind utility classes generate again. The build had run from the
  repository root, where Tailwind could not find its config or content
  files, which left 17 pages unstyled. Components written for the removed
  dark themes now use the light theme.
- Threats, Beacons, DNS Threats, Connections, and Hunt Results now show analysis
  of the loaded logs in place of built-in sample data.
- MITRE ATT&CK coverage now includes techniques from DNS threats, not only
  from beacons.
- Threat analysis no longer fails with HTTP 500 when the logs contain a
  fast-flux domain or a long connection with no received byte count.
- Sessions, host deep-dive, and session-based reports no longer return HTTP 500
  on loaded data. Session reconstruction now reads datetime timestamps, the
  DnsQuery `qtype` field, and top-level alert signature, severity, and category.
- IOC export no longer fails when a DNS threat has no domain.
- Scoring recalculation no longer returns HTTP 500 when a host has a beacon or
  DNS threat. It now reads `beacon_score` and the per-type DNS score fields.
- The Sessions, IOC export, scoring tuner, PCAP upload, and threat narrative
  components call `/api/v1` routes. They previously called unversioned paths,
  received the web app's HTML, and showed empty results.
- Publish each log reload as one complete dataset. Requests that overlap an
  ingest see the previous data until the new data is fully parsed, instead of
  an empty or partial store. Records from live ingest that arrive while a
  directory or PCAP reload is parsing are kept in the new dataset. Directory
  ingest parses off the event loop, and live-ingested records count toward
  `/api/v1/ingest/status`, which now reads all its fields from one snapshot.
- Stop showing generated detections outside demo mode. Lateral Movement
  analyzes ingested connections. HTTP Analysis and TLS Intel show an empty
  state in live mode because ingest does not yet store HTTP or TLS records, and
  their demo data stays the same across reloads. A failed request shows an
  error instead of the empty state.
- Give the four icon-only close buttons accessible names.
- Map T1590 and T1590.002 to Reconnaissance (TA0043) instead of Initial Access.
- Host deep dives read connections, DNS queries and alerts from one snapshot of
  the store.
- Format the Analytics Top Talkers axis in bytes (for example 5.59 GB) so the
  labels are no longer clipped, and show short times on the Traffic Timeline.
  The Beacons scatter plot keeps its axis label clear of the legend.
- The Packets page lists recent connections to inspect instead of always
  asking for an upload.

## [0.1.0] - 2026-06-10

First public release under the **Vervet** name (formerly "Bro Hunter").

### Changed
- **Rebranded** the project to Vervet, a sentinel-animal name in the IDS tradition
  (Snort, Suricata) that covers both the Zeek and Suricata log sources rather than
  leaning on a single engine. Environment variables moved from `BROHUNTER_*` to
  `VERVET_*` (the old prefix is still honored for one release with a deprecation
  warning).
- **Relicensed** from MIT to **Apache-2.0**.
- Rewrote the README around the product: explainable per-host scoring, MITRE
  ATT&CK mapping, and an honest note that the OSS edition is in-memory.

### Added
- `docker compose up -d --build` one-command demo: a single container serves the
  API and web UI on `:8000` and seeds a sample environment on startup.
- CI (GitHub Actions): backend `pytest`, frontend build, and a Docker image build.
- Marketing site at `site/index.html`.

### Fixed
- **Dockerfile build:** added the `pkg-config` + `libcairo2-dev` toolchain that
  `pycairo` (via `xhtml2pdf`) needs to compile; the image never built before.
- **Unified threat engine** (the per-host scoring path) crashed on any ingested
  Suricata alert or detected beacon and was never exercised end to end. Fixed a
  cluster of latent defects that the test suite had been masking:
  - `datetime` timestamps passed into float-typed MITRE mapping fields
    (long-connection analyzer and the engine's timeline/temporal bounds).
  - The engine fed unified `Alert` objects to the Suricata analyzer, which expects
    raw `SuricataAlert`; added an adapter. Also `alert.dst_ip` -> `alert.dest_ip`.
  - `BeaconResult.threat_level` did not exist; severity is now derived from the
    beacon score.
  - `_build_aggregate_indicators` was written against a `ThreatIndicator` schema
    that did not match the model; rewritten so beacon, DNS, alert, and
    long-connection indicators all populate.
  - Beacon MITRE techniques are now expanded into the consolidated per-host MITRE
    view (the code read a nonexistent `mitre_mappings`).
  - Alerts now surface on both the source and destination host profiles.
- Repaired the test suite (was 69 failing on a fresh clone, now green): correct
  time-span fixtures, required model fields, and the stale `_log_store` reference.
