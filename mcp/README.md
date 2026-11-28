# Vervet MCP server

Read-only stdio MCP server for Vervet threats, beacons, DNS findings, hosts, and cases. All tools are annotated `readOnlyHint: true` and `openWorldHint: false`. Lists accept a limit from 1 to 100 (default 50). Responses expose documented field projections; case evidence arrays and deep-dive event arrays are capped at 100.

Requires Node.js 20 or newer. `VERVET_URL` is trimmed and must be an absolute HTTP or HTTPS URL.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `VERVET_URL` | `http://localhost:8000` | Vervet API base URL |
| `VERVET_API_KEY` | unset | Sent as `X-API-Key`; never returned in errors |
| `VERVET_TIMEOUT` | `10000` | Request timeout in milliseconds, from 1 to 120000 |

Build and run:

```sh
cd mcp
npm ci
npm run build
node dist/index.js
```

An MCP client can launch the server over stdio:

```json
{
  "mcpServers": {
    "vervet": {
      "command": "node",
      "args": ["/path/to/vervet/mcp/dist/index.js"],
      "env": {
        "VERVET_URL": "http://localhost:8000",
        "VERVET_API_KEY": "your-api-key"
      }
    }
  }
}
```

## Tools

| Tool | Backend route | Result fields |
| --- | --- | --- |
| `vervet_list_threats` | `GET /api/v1/analysis/threats` | Threat score fields |
| `vervet_get_host` | `GET /api/v1/analysis/threats/{ip}` | Host profile fields |
| `vervet_list_beacons` | `GET /api/v1/hunt/beacons` | Beacon score and timing fields |
| `vervet_list_dns_threats` | `GET /api/v1/hunt/dns/threats` | `summary`, `parameters`; the backend route is an aggregate and has no limit parameter |
| `vervet_host_deep_dive` | `GET /api/v1/hosts/{ip}/deep-dive` | Profile, beacons, long connections, timeline (up to 100), statistics |
| `vervet_list_cases` | `GET /api/v1/cases` | Case summary fields; the API has no server-side limit, so the tool fetches all cases and then trims the response |
| `vervet_get_case` | `GET /api/v1/cases/{id}` | Documented case fields and up to 100 projected findings and IOCs |
| `vervet_export_case_evidence` | `POST /api/v1/cases/{id}/export?format=evidence-record` | Evidence-record projection of stored case facts |

The export endpoint reads the stored case and annotations to build the evidence record. It does not update cases, fetch references, or contact integrations. An evidence-record export can be up to 4 MiB.

## Development

```sh
npm run typecheck
npm run build
npm test
```
