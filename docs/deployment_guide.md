# UEBA-VELOX Deployment & Operations Guide

## 1. Prerequisites
- Windows 11 (or Linux) with Python 3.10+ (`venv`)
- Node.js 18+ and npm (for building/serving the React frontend)
- Read-only authenticated HTTPS access to the Elasticsearch SIEM cluster

## 2. Configuration (`.env`)
Copy `.env.example` to `.env` and populate all required secrets locally (never commit `.env`):

```dotenv
ELASTICSEARCH_URL=https://your-elasticsearch-host:9200
ELASTICSEARCH_USERNAME=your_readonly_username
ELASTICSEARCH_PASSWORD=your_readonly_password

FEATURE_STORE_HMAC_KEY=replace-with-at-least-32-byte-random-secret-key
FEATURE_WINDOW_MINUTES=15

UEBA_ADMIN_TOKEN=replace-with-strong-random-admin-token
UEBA_ANALYST_TOKEN=replace-with-strong-random-analyst-token
UEBA_VIEWER_TOKEN=replace-with-strong-random-viewer-token
UEBA_CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
UEBA_RATE_LIMIT_PER_MINUTE=120
```

Optional settings supported in `config/settings.py`:
- `APP_ENV=production` (enforces `https://` and `ELASTICSEARCH_VERIFY_CERTS=true`)
- `ELASTICSEARCH_CA_CERTS=/path/to/ca.crt`
- `UEBA_ANALYTICS_DB=/path/to/ueba_analytics.db`
- `INGESTION_CHECKPOINT_DB=/path/to/ingestion.db`

## 3. Installation

```powershell
# Backend
.\venv\Scripts\python.exe -m pip install -r requirements.txt

# Frontend
npm --prefix frontend install
npm --prefix frontend run build
```

## 4. Running Locally

1. **Verify Elasticsearch read-only connectivity & inventory:**
   ```powershell
   .\venv\Scripts\python.exe -m extraction.es_client
   .\venv\Scripts\python.exe -m extraction.discovery
   ```
2. **Start FastAPI Backend:**
   ```powershell
   .\venv\Scripts\python.exe -m uvicorn api.main:get_app --factory --host 127.0.0.1 --port 8000
   ```
3. **Start Vite Frontend Dev Server:**
   ```powershell
   npm --prefix frontend run dev
   ```
   Open `http://localhost:5173` and authenticate using your configured `UEBA_ANALYST_TOKEN` or `UEBA_ADMIN_TOKEN`.

## 5. Known Limitations
- SQLite is intended for single-node local/departmental deployments; multi-worker horizontal scaling would require migrating persistence behind a dedicated RDBMS with row-level locking.
- Several registered data streams (`logs-windows.dns_server-default`, `logs-windows.ad_directory_service-default`, `logs-iis.*`) currently have low document counts in the SIEM; Windows Sysmon Event 22 and `logs-system.security-default` provide primary DNS/network/process coverage.
- Unregistered perimeter streams such as `logs-sophos.xg-default` and `logs-generic-default` require dedicated schema adapters before onboarding.
