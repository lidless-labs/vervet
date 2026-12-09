# Vervet Contributor and Agent Guide

## GitHub agent attribution

Every issue body, pull request body, and GitHub comment an agent writes or edits on Solomon's behalf in this repository ends with this block. Keep the human author identity. Use the actual model, harness, and client. Credit only work performed, include the provider if a model name is ambiguous, and list each review pass. Report the exact checks and observed results above the block. Credit verification to the model that ran the checks.

```text
Sent on behalf of Solomon by <orchestrator model> via <harness> in <client>
Models used:
- Implementation/build: <model> via <harness>, or none
- Test/verification: <model> via <harness> (checks: listed above), or not run
- Review: <model> via <harness> for each pass, or none
```

Every agent-written review comment and review summary on Solomon's behalf also includes `Review by <model> via <harness> in <client>`.

## Project shape

- `api/` contains the FastAPI backend, routers, parsers, analysis services, and backend tests in `api/tests/`.
- `web/src/` contains the React frontend, shared components, API client, hooks, stores, and types. The shipped workbench is in `web/src/variants/v3/` and is rendered at the root route.
- `tests/` contains repository-level tests and fixtures.
- `docs/` contains architecture, configuration, and feature documentation.
- `Dockerfile` builds the frontend and packages it with the API.

For build, test, layout, and safety context, see [Worker context](docs/agent-context.md).

The backend uses Python 3.12, matching the Docker image and CI configuration. Frontend and MCP CI use Node 22. Run the following commands from the repository root.

## Verification

Create a virtual environment with Python 3.12 and install the test dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-test.txt
```

Run the backend suite from the repository root:

```bash
source .venv/bin/activate
python -m pytest -q
```

Install frontend dependencies and run the frontend lint and build checks used in CI:

```bash
npm ci
npm run lint
npm run build
```

Run `make lint` from the repository root to check both the backend with Ruff and the frontend with ESLint.

Build the production container image:

```bash
docker build -t vervet:local .
```

Do not weaken, skip, or delete a failing test or verification gate to get a passing result. Fix the cause or report the failure.

## Hard prohibitions

- Read `package.json` and `Makefile` before documenting or running a project command; use only scripts and targets that exist there.
- Do not invent an unverified command, script, or target. If a required command is blocked, report the exact blocker and stop instead of guessing a workaround.

## API environment rules

- `VERVET_API_KEY` requires the key in the `X-API-Key` header on API routes. Unkeyed mode defaults to allowing loopback socket peers without forwarding headers. A same-host forwarder that adds no forwarding header, including `ssh -L`, `socat`, `kubectl port-forward`, or a bare nginx `proxy_pass`, bypasses the peer check. Set `VERVET_API_KEY` for proxied or tunnelled deployments.
- Unkeyed mode checks Host against `localhost`, `127.0.0.1`, `[::1]`, and the comma-separated hostnames in `VERVET_ALLOWED_HOSTS`. The setting defaults to empty. Omit ports.
- `VERVET_ALLOW_INSECURE=true` allows any peer and forwarding headers in unkeyed mode. Host checks still apply. The Compose demo uses this setting with a loopback-only port mapping. Set a key and remove the override before changing the mapping.
- `VERVET_ENV` defaults to `development`. With `production` or `prod`, the API refuses to start unless `VERVET_API_KEY` is set.
- Set `VERVET_LOG_ROOT` to enable directory ingestion in production. In any environment, a configured root confines directory ingestion to its subtree.
- The API and Vite dev servers bind to `127.0.0.1` by default. Override `make dev-backend` with `HOST` and Vite with `VERVET_DEV_HOST`. The Docker image listens on all container interfaces.
- Never expose an instance without API-key authentication to an untrusted network. Use a secure key for production deployments.
- `VERVET_DEMO_MODE=true` enables demo data at startup.
