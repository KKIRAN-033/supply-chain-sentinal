# 🛡️ Supply-Chain Sentinel

**Software Supply-Chain Security Platform**

Evidence-based risk estimation, dependency security analysis, and supply-chain threat detection.

## Architecture

```
REACT FRONTEND → FASTAPI API → SCAN ORCHESTRATOR
                                      ↓
            SBOM/Manifest Parsing → Normalization → PURL
                                      ↓
                              Dependency Graph (NetworkX)
                                      ↓
                        Threat Intelligence (Local + OSV)
                                      ↓
              ┌─────────────┬──────────────┬────────────────┬──────────┐
        Vulnerability  Behavioral  Typosquatting  Reputation  Health
              └─────────────┴──────────────┴────────────────┴──────────┘
                                      ↓
                    Signal Processing → Context → Blast Radius
                                      ↓
                          Deterministic Risk Engine
                                      ↓
                    Policy Engine → ALLOW / REVIEW / BLOCK
                                      ↓
                      Remediation → Risk History → Storage
```

## Supported Inputs

| Format | Status |
|--------|--------|
| CycloneDX JSON | ✅ Primary |
| SPDX JSON | ✅ Primary |
| package.json | ✅ Manifest |
| package-lock.json (v1/v2/v3) | ✅ Lockfile |
| requirements.txt | ✅ Manifest |
| poetry.lock | ✅ Lockfile |
| go.mod | ✅ Manifest (Go modules, direct vs `// indirect`) |
| Cargo.toml | ✅ Manifest (Rust / crates.io) |

## Security Engines

1. **Vulnerability Engine** — Known CVEs via local fixtures + OSV enrichment
2. **Behavioral Engine** — Static detection of suspicious install scripts (curl, wget, eval, exec, child_process)
3. **Typosquatting Engine** — Levenshtein distance against protected package dictionary
4. **Reputation Engine** — Known malicious/suspicious package database
5. **Dependency Health** — Unpinned versions, wildcard ranges, missing licenses

## Risk Model

- **Score**: 0–100 deterministic weighted combination
- **Levels**: LOW (0–30), MEDIUM (31–60), HIGH (61–80), CRITICAL (81–100)
- **Confidence**: 0.0–1.0 based on data quality and source diversity
- **Data Quality**: COMPLETE / PARTIAL / MINIMAL / UNKNOWN

> Risk Score ≠ Confidence. A score of 87 with confidence 0.71 means "high risk signal with partial data."

## Policy Engine

| Environment | CRITICAL | HIGH | MEDIUM | LOW |
|-------------|----------|------|--------|-----|
| Production  | BLOCK    | REVIEW | ALLOW | ALLOW |
| Staging     | REVIEW   | REVIEW | ALLOW | ALLOW |
| Development | REVIEW   | ALLOW  | ALLOW | ALLOW |

Custom per-project policies supported.

## Quick Start (Local Development)

> Local development and automated tests default to SQLite WAL (`backend/data/sentinel.db`). Production requires managed PostgreSQL.

### Backend
```bash
cd backend
pip install -r requirements.txt
# Optional: seed sanitized demo baseline data (6 projects, 305 audit logs)
python -m app.db.seed --if-empty
# Local dev one-time provisioning option: set SCS_BOOTSTRAP_TOKEN (recommended)
# or SCS_BOOTSTRAP_ADMIN_USERNAME / SCS_BOOTSTRAP_ADMIN_PASSWORD
python main.py
# Runs on http://localhost:8000
```

### Production Provisioning & Required Environment Variables

Production startup (`SCS_ENVIRONMENT=production`) fails closed unless the following are configured:

1. **Managed PostgreSQL Database (`SCS_DATABASE_URL`)**:
   - Ephemeral SQLite is rejected in production unless `SCS_ALLOW_SQLITE_IN_PRODUCTION=True` is explicitly set with durable disk storage.
   - `render.yaml` expects an **external PostgreSQL** database (e.g., Neon PostgreSQL) supplied via `SCS_DATABASE_URL` (use a direct/non-pooled URL for `app.db.init_schema` session-level advisory locks). Verify database, worker, scheduler, and queue health via `GET /health/ready` (`checks.database`, `worker_alive`, `intel_scheduler_alive`, `queue`).
2. **Cryptographic & Transport Security**:
   - `SCS_SECRET_KEY`: Random secret string (`>= 32` characters, non-placeholder).
   - `SCS_CORS_ORIGINS`: Explicit JSON origin allowlist (wildcard `*` forbidden; `SCS_CORS_ORIGIN_REGEX` rejects catch-all patterns).
   - `SCS_TRUSTED_HOSTS`: Explicit allowed `Host` values (wildcard `*` forbidden).
   - `SCS_TRUST_PROXY_HEADERS`: `True` when deployed behind Render/reverse-proxy `X-Forwarded-For` ingress.
   - `SCS_WEBHOOK_SECRET`: Required for GitHub webhook HMAC-SHA256 verification.
3. **One-Time Initial Admin Provisioning (`SCS_ALLOW_PUBLIC_BOOTSTRAP=False`)**:
   - Public unauthenticated bootstrap is disabled by default and rejected at startup in production.
   - Provision the single initial administrator via either:
     - `SCS_BOOTSTRAP_ADMIN_USERNAME` + `SCS_BOOTSTRAP_ADMIN_PASSWORD` (`12+` chars, upper/lower/digit) at first boot, **or**
     - `SCS_BOOTSTRAP_TOKEN` (`>= 24` chars) passed via `X-Bootstrap-Token` to `POST /api/v1/auth/bootstrap`.
   - Service/CI automation uses database-backed, role-scoped API keys (`sck_...`) created via `POST /api/v1/auth/api-keys`.
4. **Render Worker Topology & Standalone Cron Runner**:
   - `render.yaml` runs `uvicorn ... --workers 1` to avoid duplicate in-process scan workers and duplicate intelligence polling on a single 512 MB instance.
   - Optional standalone one-shot maintenance/monitoring cycle (stale job recovery, due intelligence sync, scheduled rescans, stale `SENDING` alert recovery & notification retries):
     ```bash
     cd backend && python -m app.engine.cron_runner
     ```
   - When offloading scheduled monitoring to a Render Cron Job, set `SCS_ENABLE_INTELLIGENCE_SCHEDULER=false` and `SCS_ENABLE_SCHEDULED_RESCANS=false` on the web service.
5. **Alert Notifications (Optional Email / Webhook)**:
   - Configure organization-scoped preferences (enabled, email recipients, webhook URL, `min_severity`, `notify_fix_available`) via `GET/PUT /api/v1/alerts/settings` or Settings UI.
   - Global SMTP/webhook fallback variables: `SCS_FRONTEND_URL`, `SCS_ALERT_WEBHOOK_URL`, `SCS_SMTP_HOST`, `SCS_SMTP_PORT`, `SCS_SMTP_USER`, `SCS_SMTP_PASSWORD`, `SCS_SMTP_USE_TLS`, `SCS_ALERT_EMAIL_FROM`, `SCS_ALERT_EMAIL_TO`, `SCS_ALERT_NOTIFICATION_MAX_ATTEMPTS`, `SCS_ALERT_SENDING_STALE_SECONDS`.

### Frontend
```bash
cd frontend
npm install
npm run dev
# Runs on http://localhost:5173
```

### API
```
POST /api/v1/projects                    — Create project
GET  /api/v1/projects                    — List projects
POST /api/v1/projects/{id}/scans         — Start scan (returns 202)
GET  /api/v1/scans/{id}/status           — Poll scan progress
GET  /api/v1/scans/{id}/report           — Full scan report
GET  /api/v1/scans/{id}/findings         — Findings list
GET  /api/v1/projects/{id}/risk-history  — Risk trend
GET  /api/v1/projects/{id}/dependencies  — Dependency graph
GET  /api/v1/projects/{id}/policies      — Policies
POST /api/v1/projects/{id}/policies      — Create policy
POST /api/v1/scans/{id}/simulate         — Non-mutating single/batch What-If risk simulation
GET  /api/v1/alerts                      — List organization alerts
GET  /api/v1/alerts/settings             — Get org notification preferences
PUT  /api/v1/alerts/settings             — Update org notification preferences
POST /api/v1/alerts/match-now            — Org-scoped advisory-to-project match
GET  /health/ready                       — Readiness, worker, scheduler & queue metrics
```


## Limitations

This system provides **evidence-based risk estimation**, not prediction guarantees.

- Same observable signals can be compatible with multiple future outcomes
- Unknown information remains UNKNOWN, never silently becomes SAFE
- Confidence and data quality are always reported alongside scores
- LLM/AI never determines final risk score, severity, or policy decisions
- External intelligence timeout does not fail a scan

## Tech Stack

- **Backend**: Python 3.11, FastAPI, SQLAlchemy, SQLite WAL (dev/test) / PostgreSQL (production), NetworkX
- **Frontend**: React, TypeScript, Vite, Tailwind CSS, Recharts, Cytoscape.js
- **Intelligence**: Normalized persistent cache + OSV.dev, GitHub Security Advisories (GHSA), NVD API 2.0, CISA KEV, and CVE CNA (CVE Services v5)
- **AI Security Analyst**: NVIDIA NIM (`nvidia/nemotron-3.5-lightning-30b-a3b`) with deterministic fallback

## NVIDIA NIM & Vulnerability Intelligence Configuration

- Configuration loads from `backend/.env` with the `SCS_` prefix (process environment variables override `.env`). See [.env.example](.env.example).
- **NVIDIA Trial Privacy & Security Terms**: Trial requests to `integrate.api.nvidia.com` may record prompts and completions under NVIDIA trial terms. Supply-Chain Sentinel strips source code, credentials, and raw SBOM uploads before sending compact normalized evidence summaries, and keeps all CVEs, fixed versions, risk scores, and policy verdicts strictly backend-authoritative.
- **Data Freshness Disclosure**: Upstream advisories are synchronized on configurable background intervals (`SCS_OSV_SYNC_INTERVAL_SECONDS=600`, `SCS_GHSA_SYNC_INTERVAL_SECONDS=900`, `SCS_NVD_SYNC_INTERVAL_SECONDS=1800`, `SCS_KEV_SYNC_INTERVAL_SECONDS=3600`) alongside scan-time batch enrichment for submitted packages. `GET /api/v1/intelligence/freshness` separates upstream publication/update timestamps from local application fetch timestamps and raises stale-data warnings when sources exceed `SCS_INTELLIGENCE_MAX_STALE_SECONDS`.
