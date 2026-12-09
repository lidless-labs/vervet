# Worker context

## Build and verification

CI uses Python 3.12 and Node 22. From the repository root, set up and run the backend checks:

```bash
python3 -m venv .venv
./.venv/bin/pip install -r requirements-test.txt
./.venv/bin/python -m pytest -q
./.venv/bin/ruff check api tests
```

The root package builds and lints the React UI:

```bash
npm ci
npm run lint
npm run build
```

Build the full container with `docker build -t vervet:ci .`. MCP has a separate package and lockfile under `mcp/`. Run its CI checks from that directory:

```bash
npm ci
npm run typecheck
npm run build
npm test
```

## Layout

- `api/` contains the FastAPI backend, routers, parsers, and analysis services. Backend tests are in `api/tests/`.
- `web/src/` contains the React frontend. The shipped workbench lives in `web/src/variants/v3/`.
- `mcp/` contains the separate MCP server package and tests.
- `tests/` contains repository-level tests and fixtures. `docs/` holds architecture and configuration guides.
- `Dockerfile` builds the frontend and packages it with the API.

## Traps

- Use Python 3.12, as CI and the Dockerfile do. Install backend test and lint packages from `requirements-test.txt`.
- Root `package.json` has lint and build scripts, but no test script. CI checks the root frontend with `npm run lint` and `npm run build`.
- Run MCP package commands from `mcp/`. It has its own lockfile and test script.
- Production mode requires `VERVET_API_KEY`. `VERVET_LOG_ROOT` confines directory ingestion to its configured subtree.
