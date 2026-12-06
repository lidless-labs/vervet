# Vervet

## What it does

Vervet is a self-hosted workbench for hunting threats in Zeek and Suricata logs. It scores hosts using signals such as periodic beacons, DNS tunneling, and IDS alerts. The React workbench lets analysts inspect the reasons for a score, follow MITRE ATT&CK mappings, and save findings to cases.

This README describes [the current source on main](https://github.com/lidless-labs/vervet/tree/main). The latest GitHub release, [v0.1.1](https://github.com/lidless-labs/vervet/releases/tag/v0.1.1), predates the MCP server. Both npm manifests on main are private and declare version `0.1.0`. Lidless Labs Vervet has no public npm or PyPI package. The [npm package named `vervet`](https://registry.npmjs.org/vervet/latest) belongs to another project.

## Screenshots

These screenshots use the bundled demo data, which `docker compose up` loads by default. Its public and internal host addresses come from the documentation ranges 192.0.2.0/24, 198.51.100.0/24, and 203.0.113.0/24.

Host Ranking orders hosts by composite threat score and shows the MITRE ATT&CK techniques behind each score.

![Host Ranking page listing four hosts with threat scores, levels, indicator counts, and ATT&CK technique tags](docs/assets/screenshots/hosts.png)

The host deep-dive breaks one host's score into its connections, DNS activity, alerts, beacons, and timeline.

![Host deep-dive for 192.0.2.14 showing a critical threat score of 82, its ATT&CK techniques, and traffic totals](docs/assets/screenshots/host-detail.png)

Hunt Hypotheses turns common investigations into step-by-step plans tagged with ATT&CK techniques.

![Hunt Hypotheses page with five hunt plans, including DNS tunneling and C2 beaconing](docs/assets/screenshots/hypotheses.png)

## Install and run

### Docker Compose

```sh
git clone https://github.com/lidless-labs/vervet.git
cd vervet
docker compose up -d --build
```

Open port 8000 on the local loopback address. The container serves the workbench at `/`, FastAPI documentation at `/docs`, and a health check at `/health`. Compose enables demo data and publishes the port on loopback. It sets `VERVET_ALLOW_INSECURE=true` because Docker forwards requests over the container network. Set `VERVET_API_KEY` and remove the override before changing the port mapping. Stop the service with `docker compose down`. A bare `docker run -p ...` needs `VERVET_API_KEY` because requests through the published port arrive from the Docker bridge and receive HTTP 403 on API routes in the default unkeyed mode.

For your own logs, set `VERVET_DEMO_MODE` to `false` in [docker-compose.yml](docker-compose.yml), mount a directory such as `./logs` at `/logs` read-only, and set `VERVET_LOG_ROOT` to `/logs`. Start the service and call `POST /api/v1/ingest/directory` with the JSON body `{"path":"/logs"}`. The batch loader reads Zeek connection and DNS logs in newline-delimited JSON and Suricata `eve.json` flows, DNS events, and alerts. Loading a directory replaces the current batch.

### Run from source

Use Python 3.12 and Node.js 20.19+ within the 20.x line or Node.js 22.12+. CI and the Docker frontend build use Node.js 22. Python dependencies may require a compiler, `pkg-config`, and Cairo headers.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
VERVET_DEMO_MODE=true uvicorn api.main:app --port 8000
```

In a second terminal at the repository root, run the Vite dev server. It serves the workbench at `127.0.0.1:5174` and proxies API requests to `127.0.0.1:8000`. Both dev servers bind to IPv4 loopback by default. Set `HOST` for `make dev-backend` or `VERVET_DEV_HOST` for Vite to override the bind address.

```sh
npm ci
npm run dev
```

### MCP server

The TypeScript MCP server runs over stdio and calls a running Vervet API. Build it with `npm --prefix mcp ci` and `npm --prefix mcp run build`. Configure your client to launch `node` with the path to `mcp/dist/index.js` as its argument. See the [MCP setup guide](mcp/README.md) for client configuration and response fields.

| Task | Tools |
| --- | --- |
| Threats and hosts | `vervet_list_threats`, `vervet_get_host`, `vervet_host_deep_dive` |
| C2 and DNS hunts | `vervet_list_beacons`, `vervet_list_dns_threats` |
| Cases and evidence | `vervet_list_cases`, `vervet_get_case`, `vervet_export_case_evidence` |

All eight tools are read-only. The evidence export uses `POST` to render a stored case as an evidence record. The MCP server registers no mutation tools.

## Configure

Set API environment variables before starting Uvicorn or in the Compose service environment. The [API settings](api/config/__init__.py) define the defaults.

| Variable | Default | Effect |
| --- | --- | --- |
| `VERVET_ENV` | `development` | Set to `production` or `prod` to require an API key at startup. |
| `VERVET_API_KEY` | Unset | Require `X-API-Key` on API requests. |
| `VERVET_ALLOW_INSECURE` | `false` (`true` in Compose) | Allow any peer and forwarding headers in unkeyed mode. Host checks still apply. |
| `VERVET_ALLOWED_HOSTS` | Empty | Comma-separated hostnames allowed in unkeyed mode in addition to loopback hosts. |
| `VERVET_DEMO_MODE` | `false` (`true` in Compose) | Load bundled demo data at startup. |
| `VERVET_LOG_ROOT` | Unset | Confine directory ingestion to a configured tree. Required for directory ingestion in production. |
| `VERVET_API_PREFIX` | `/api/v1` | Prefix for the analysis, ingest, and other resource routes. Keep the default for MCP. |
| `VERVET_CASES_DIR` | Not supported | Cases are stored in `data/cases` by the current case manager. |
| `VERVET_SETTINGS_FILE` | `vervet_settings.json` | File for runtime settings. Docker uses `/app/data/vervet_settings.json`. |
| `VERVET_SCORING_WEIGHTS_FILE` | `api/config/scoring_weights.json` | File for scoring weights. Docker uses `/app/data/scoring_weights.json`. |
| `VERVET_RATE_LIMIT_ENABLED`, `VERVET_RATE_LIMIT_HOURLY`, `VERVET_RATE_LIMIT_DAILY` | `true`, `5`, `15` | Enable upload rate limits and set per-IP hourly and daily quotas. |
| `PORT` | `8000` | Listening port in the Docker entrypoint. |

The MCP process accepts `VERVET_URL` (defaults to the local API over HTTP on port 8000), `VERVET_API_KEY` (unset by default, use the API's key if configured), and `VERVET_TIMEOUT` (`10000` milliseconds). Set these in the MCP client's environment for the server process.

## How it works

```text
Zeek conn/DNS logs and Suricata eve.json
  -> Directory ingest
  -> Zeek and Suricata parsers
  -> In-memory log store
  -> Unified threat engine
  -> Host scores at /api/v1/analysis/threats
```

The [ingest route](api/routers/ingest.py) hands the directory to the [log store](api/services/log_store.py), which parses and indexes the records. The [analysis routes](api/routers/analysis.py) use the [unified threat engine](api/services/unified_threat_engine.py) to combine periodic callbacks, DNS detections, IDS alerts, and long connections into host scores and supporting evidence. Loading another batch or restarting the API clears the in-memory index. Cases are stored on disk. Mount persistent storage for case files that must survive container replacement.

## Safety

**Behaviour change.** Without an API key, API routes accept only a loopback socket peer, an allowed Host, and requests without forwarding headers by default. Host defaults are `localhost`, `127.0.0.1`, and `[::1]`. The gate trusts the socket peer. A same-host forwarder that adds no forwarding header, such as `ssh -L`, `socat`, `kubectl port-forward`, or a bare nginx `proxy_pass`, bypasses the peer check. Set `VERVET_API_KEY` for proxied or tunnelled deployments. For deployments on an untrusted network, use HTTPS and set `VERVET_ENV=production` with a secure `VERVET_API_KEY`. In a keyed workbench, enter the key under **Settings → API Authentication**. Scope directory ingestion with `VERVET_LOG_ROOT` and mount only the logs you intend to ingest.

## Why not RITA, Arkime, or Security Onion alone?

| Tool | Primary job | Risk explainability | Infrastructure footprint |
| --- | --- | --- | --- |
| **Vervet** | Per-host threat hunting across Zeek and Suricata logs (beacons, DNS tunneling, lateral movement) | Per-host score with evidence chains and MITRE ATT&CK mapping | Reads local logs, SQLite + FastAPI + React + optional MCP |
| RITA | Automated beacon and long-connection scoring | Beacon score tables | Requires MongoDB + scheduled log import |
| Arkime | Full PCAP indexing and session search | Raw session viewer | OpenSearch cluster + capture nodes |
| Security Onion | Full-stack SIEM + NSM platform | Alert queues across components | Heavy multi-service VM/cluster |

Keep Arkime for full-packet capture and Security Onion for a full SIEM appliance. Use Vervet when you already have Zeek or Suricata logs on disk and want explainable per-host risk rankings and ATT&CK evidence chains without standing up MongoDB or OpenSearch.

## FAQ

**Does Vervet tap my network interface or modify firewall rules?**
No. Vervet reads existing Zeek and Suricata log files and never touches live traffic or network devices.

**Can an AI client query Vervet findings directly?**
Yes. Vervet includes an MCP server exposing host risk scores, evidence chains, and alert pivots to Claude, Cursor, and Codex.

**What license does Vervet use?**
Apache-2.0.

## Part of Lidless Labs

`vervet` is maintained by [Lidless Labs](https://lidless.dev) ([GitHub](https://github.com/lidless-labs), [vervet.dev](https://vervet.dev)). Related NSM and SOC tools:

- [zeek-mcp](https://github.com/lidless-labs/zeek-mcp) - conversational Zeek and Suricata NSM log hunting over MCP
- [suricata-mcp](https://github.com/lidless-labs/suricata-mcp) - Suricata IDS/IPS EVE JSON alert triage and rule inspection
- [mitre-mcp](https://github.com/lidless-labs/mitre-mcp) - local MITRE ATT&CK technique and threat group lookups
- [soc-stack](https://github.com/lidless-labs/soc-stack) - one-command Proxmox SOC lab with Wazuh, TheHive, Cortex, MISP, Zeek, and Suricata

## Development

Run these checks from the repository root after activating the Python environment.

```sh
pip install -r requirements-test.txt
python -m pytest -q
npm ci
make lint
npm run build
npm --prefix mcp ci
npm --prefix mcp run typecheck
npm --prefix mcp run build
npm --prefix mcp test
```

The default pytest run excludes tests marked `slow` in [pyproject.toml](pyproject.toml). `make lint` runs Ruff and ESLint. The frontend build writes to `web/dist/`. See the [CI workflow](.github/workflows/ci.yml) for the dependency audit and container smoke test.

Licensed under the [Apache License 2.0](LICENSE).
