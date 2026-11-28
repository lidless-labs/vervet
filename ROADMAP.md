# Vervet Roadmap

## Completed work

- [x] Phase 1A: PCAP upload and threat timeline
- [x] Phase 1B: IOC export, session reconstruction, and scoring tuner
- [x] Phase 2: Threat intelligence, reports, analytics, and live capture
- [x] Phase 3: PCAP workflow, settings, search, and notifications
- [x] Phase 4A: Packet inspector, demo mode, and dashboard polish
- [x] Phase 4B: Custom detection rules and Sigma import
- [x] Phase 4C/4D: Case management and add-to-case workflows
- [x] Phase 5: Reporting, analyst workflow, trends, and host deep dive
- [x] Phase 6: Detection depth and integration improvements

## Phase 7: External integrations

- [x] TheHive case export endpoint (`/api/v1/integrations/thehive/cases/from-case/{case_id}`)
- [x] Wazuh alert correlation for case indicators
- [x] MISP enrichment for case indicators
- [ ] MCP server wrapper for agent-native querying

## Phase 8: Live operations

- [x] Dashboard refresh through the incremental events endpoint (`/api/v1/live/events`)
- [x] Live Zeek log ingest endpoint (`/api/v1/live/ingest/zeek`)
- [x] Suricata EVE streaming ingest endpoint (`/api/v1/live/ingest/suricata`)
- [ ] Live Zeek log tailing for near-real-time updates
- [ ] Alert suppression and noise controls
- [ ] Multi-sensor support

## Phase 9: Team workflow

- [x] PDF reports
- [x] Hunt hypotheses
- [x] Annotations
- [x] Trend analysis
- [x] Case evidence-record export (`POST /api/v1/cases/{case_id}/export?format=evidence-record`)
- [ ] Collaborative analyst workflow with shared queues and assignment locking

## Future work

- Durable persistence for the analysis index and audit trail, so investigations can survive restarts and support team use.
