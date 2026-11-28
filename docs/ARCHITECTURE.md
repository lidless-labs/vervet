# Architecture

## System overview

Vervet is a self-hosted network threat hunting application for Zeek and Suricata logs. A FastAPI backend parses and analyzes log data, and a React frontend presents findings, cases, reports, and investigation workflows. The Docker image builds the frontend and serves it with the API from one container.

## Project layout

- `api/` contains the FastAPI application, routers, parsers, detection and analysis services, and backend tests.
- `web/src/` contains the React application, shared components, API client, hooks, stores, and types.
- `web/src/variants/v3/` is the remaining directory for the shipped workbench and its pages. The root route renders this workbench.
- `docs/` contains project and feature documentation.

## Frontend

The frontend uses React 18, TypeScript, Vite, and Tailwind CSS. `web/src/stores/` contains a small dependency-free store layer. `web/src/App.tsx` routes the root path to the workbench in `web/src/variants/v3/App.tsx`. Its pages cover dashboards, connections, threats, hosts, hunts, cases, reports, settings, and related analysis workflows.

The Vite development server listens on port 5174, as configured in `web/vite.config.ts`. Its `/api` proxy forwards requests to the backend on port 8000. Frontend code reads both `VITE_API_BASE` and `VITE_API_URL`. When hosting the API separately, set both variables to the same API origin; leaving them unset uses same-origin API paths.

## Backend and data flow

The API uses FastAPI and Pydantic. Its routers expose log ingestion, analysis, threat and host views, cases, reports, integrations, and exports under the configured API prefix (`/api/v1` by default).

Supported input includes Zeek JSON and TSV logs and Suricata `eve.json`; see [Log Ingestion README](../LOG_INGESTION_README.md) for parser details.

The main analysis flow is:

1. Accept Zeek or Suricata log data through the API.
2. Parse records into the application's event and model structures.
3. Run detection and analysis services over the parsed data.
4. Return findings and supporting data to the frontend for investigation.
5. Allow analysts to organize findings into cases and export case data.

Case evidence can be exported as JSON, HTML, STIX, or the evidence-record format. The evidence-record export uses stored case facts and does not fetch external references. See [Case evidence export](evidence-record-export.md) for the format and field mappings.

## Runtime and persistence

The Docker image serves the API on port 8000 and includes the built frontend. During local development, run the frontend and API separately. The analysis log index is held in memory. Some investigation records, including cases, annotations, and hypotheses, are file-backed under the application data directory.

API key authentication is disabled when `VERVET_API_KEY` is unset. Production startup (`VERVET_ENV=production`) requires `VERVET_API_KEY` and exits if it is missing. See [Configuration](CONFIGURATION.md) for the relevant settings and development commands.
