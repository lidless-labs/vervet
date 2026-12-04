# Configuration

## Frontend

The React application is under `web/src/`. For local development, install the root npm dependencies and start Vite:

```bash
npm ci
npm run dev
```

Vite binds to `127.0.0.1:5174` by default. Its proxy forwards `/api` requests to `127.0.0.1:8000` and rewrites `/api` to `/api/v1`.

| Variable | Description | Default |
| --- | --- | --- |
| `VERVET_DEV_HOST` | Override the Vite development bind address. | `127.0.0.1` |
| `VITE_API_BASE` | API origin used by many pages and components. | Empty; same-origin paths |
| `VITE_API_URL` | API origin used by the API client and other pages and components. | Empty; same-origin paths |

When hosting the API separately, set `VITE_API_BASE` and `VITE_API_URL` to the same API origin. Both variables are compiled into frontend assets by Vite.

## Backend

The FastAPI application binds to `127.0.0.1:8000` in the local development setup. Override the address for `make dev-backend` with `HOST`. Install backend dependencies, then start the API from the repository root:

```bash
pip install -r requirements.txt
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

| Variable | Description | Default |
| --- | --- | --- |
| `VERVET_API_KEY` | API key required in the `X-API-Key` request header when configured. | Unset |
| `VERVET_ALLOW_INSECURE` | Allow API requests from any client when no API key is set. | `false` (`true` in Compose) |
| `VERVET_ENV` | Runtime environment. Production startup requires `VERVET_API_KEY` and exits if it is missing. | `development` |
| `VERVET_DEMO_MODE` | Enable loading demo data at startup when set to `true`, `1`, or `yes`. | Disabled |
| `VERVET_LOG_ROOT` | Restrict directory ingestion to this log root when configured. Production rejects directory ingest requests with HTTP 403 until a root is set. | Unset |

**Behaviour change.** With no key configured, the API accepts only direct loopback requests by default. Requests from other peers, or requests carrying `X-Forwarded-For`, `Forwarded`, or `X-Real-IP`, receive HTTP 403.

Set `VERVET_ENV=production` and a secure `VERVET_API_KEY` for production. API clients supply the key in the `X-API-Key` header. In the workbench, enter it under **Settings → API Authentication**.

The API prefix defaults to `/api/v1`. Settings are defined in `api/config/` and read with the `VERVET_` environment prefix.

## Docker

The Dockerfile builds the frontend and packages it with the FastAPI service. Build and run the container from the repository root:

```bash
docker build -t vervet:local .
docker compose up -d --build
```

The container listens on all container interfaces on port 8000. The Compose demo publishes that port on host loopback and enables `VERVET_ALLOW_INSECURE` to admit traffic from the Docker network. Set `VERVET_API_KEY` and remove the override before changing the port mapping. Set `VERVET_LOG_ROOT` to the mounted log directory if you use directory ingestion in production.
