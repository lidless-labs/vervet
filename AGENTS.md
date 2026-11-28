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

The backend uses Python 3.12, matching the Docker image and CI configuration. Frontend CI uses Node 20. Run the following commands from the repository root.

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

Install frontend dependencies and run the frontend build gate:

```bash
npm ci
npm run build
```

The current `npm run lint` setup is not a gate yet and is tracked separately. It needs working ESLint configuration and a typescript-eslint version that supports the locked TypeScript version. Do not report lint as passing until that work is complete.

Build the production container image:

```bash
docker build -t vervet:local .
```

Do not weaken, skip, or delete a failing test or verification gate to get a passing result. Fix the cause or report the failure.

## Hard prohibitions

- Read `package.json` and `Makefile` before documenting or running a project command; use only scripts and targets that exist there.
- Do not invent an unverified command, script, or target. If a required command is blocked, report the exact blocker and stop instead of guessing a workaround.

## API environment rules

- `VERVET_API_KEY` configures API-key authentication. When set, requests must provide the key in the `X-API-Key` header. When unset, authentication is disabled.
- `VERVET_ENV` defaults to `development`. If it is `production`, the API refuses to start unless `VERVET_API_KEY` is set.
- Never expose an instance without API-key authentication to an untrusted network. Use a secure key for production deployments.
- `VERVET_DEMO_MODE=true` enables demo data at startup.
