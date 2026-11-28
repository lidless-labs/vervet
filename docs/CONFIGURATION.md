# Configuration

## Frontend

The React application is under `web/src/`. For local development, install the root npm dependencies and start Vite:

```bash
npm ci
npm run dev
```

Vite listens on `http://localhost:5174` (`web/vite.config.ts`). Its proxy forwards `/api` requests to `http://localhost:8000` and rewrites `/api` to `/api/v1` (hardcoded in `web/vite.config.ts`).

| Variable | Description | Default |
| --- | --- | --- |
| `VITE_API_BASE` | API origin used by many pages and components. | Empty; same-origin paths |
| `VITE_API_URL` | API origin used by the API client and other pages and components. | Empty; same-origin paths |

When hosting the API separately, set `VITE_API_BASE` and `VITE_API_URL` to the same API origin. Both variables are compiled into frontend assets by Vite.

## Backend

The FastAPI application listens on port 8000 in the documented local development setup. Install backend dependencies, then start the API from the repository root:

```bash
pip install -r requirements.txt
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

| Variable | Description | Default |
| --- | --- | --- |
| `VERVET_API_KEY` | API key required in the `X-API-Key` request header when configured. | Unset; authentication is disabled |
| `VERVET_ENV` | Runtime environment. Production startup requires `VERVET_API_KEY` and exits if it is missing. | `development` |
| `VERVET_DEMO_MODE` | Enable loading demo data at startup when set to `true`, `1`, or `yes`. | Disabled |
| `VERVET_LOG_ROOT` | Restrict directory ingestion to this log root when configured. | Unset |

Do not expose an instance without authentication to an untrusted network. Set both `VERVET_ENV=production` and a secure `VERVET_API_KEY` for production use. The API key is supplied in the `X-API-Key` header. The current UI does not attach this header to its requests, so a keyed deployment currently needs a reverse proxy to add it.

The API prefix defaults to `/api/v1`. Settings are defined in `api/config/` and read with the `VERVET_` environment prefix.

## Docker

The Dockerfile builds the frontend and packages it with the FastAPI service. Build and run the container from the repository root:

```bash
docker build -t vervet:local .
docker compose up -d --build
```

The container exposes the API and frontend together on port 8000. Configure runtime variables through the environment section in `docker-compose.yml` or your container orchestrator. For production, provide `VERVET_ENV=production` and `VERVET_API_KEY`.
