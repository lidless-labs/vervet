# Configuration

## Frontend

The React application is under `web/src/`. For local development, install the root npm dependencies and start Vite:

```bash
npm ci
npm run dev
```

Vite binds to `127.0.0.1:5174` by default. Its proxy forwards `/api` requests to `127.0.0.1:8000` and rewrites `/api` to `/api/v1`. It sets the backend Host to `127.0.0.1:8000` and adds forwarding headers when the Vite bind is outside loopback. Set `VERVET_API_KEY` when serving Vite to the LAN.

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
| `VERVET_ALLOW_INSECURE` | Allow any peer and forwarding headers in unkeyed mode. Host checks still apply. | `false` (`true` in Compose) |
| `VERVET_ALLOWED_HOSTS` | Comma-separated hostnames or IP literals allowed in unkeyed mode in addition to loopback hosts. Omit ports. | Empty |
| `VERVET_ENV` | Runtime environment. Both `production` and `prod` require `VERVET_API_KEY` at startup. | `development` |
| `VERVET_DEMO_MODE` | Enable loading demo data at startup when set to `true`, `1`, or `yes`. | Disabled |
| `VERVET_LOG_ROOT` | Restrict directory ingestion to this log root when configured. Production rejects directory ingest requests with HTTP 403 until a root is set. | Unset |

**Behaviour change.** By default, unkeyed API routes require a loopback socket peer, an allowed Host, and the absence of forwarding headers. Allowed Host defaults are `localhost`, `127.0.0.1`, and `[::1]`. A mismatch returns HTTP 403 on API routes. `/docs`, `/openapi.json`, `/health`, and static assets are outside this gate.

Unkeyed mode trusts the socket peer. A same-host forwarder that adds no forwarding header, such as `ssh -L`, `socat`, `kubectl port-forward`, or a bare nginx `proxy_pass`, bypasses the peer check. Set `VERVET_API_KEY` for proxied or tunnelled deployments.

Set `VERVET_ENV=production` and a secure `VERVET_API_KEY` for production. API clients supply the key in the `X-API-Key` header. In the workbench, enter it under **Settings → API Authentication**.

The API prefix defaults to `/api/v1`. Settings are defined in `api/config/` and read with the `VERVET_` environment prefix.

## Docker

The Dockerfile builds the frontend and packages it with the FastAPI service. Build and run the container from the repository root:

```bash
docker build -t vervet:local .
docker compose up -d --build
```

The container listens on all container interfaces on port 8000. The Compose demo publishes that port on host loopback and enables `VERVET_ALLOW_INSECURE` to admit traffic from the Docker network. Set `VERVET_API_KEY` and remove the override before changing the port mapping. Set `VERVET_LOG_ROOT` to the mounted log directory if you use directory ingestion in production.
