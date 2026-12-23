# RAM Antivirus — Cloud Security AI Platform

**Multi-Layer Cloud Threat Detection, ML Anomaly Analytics, CSPM/CIEM & Automated Remediation**

---

## Live Production Deployment (`ap-southeast-2`)

- **Primary CDN (CloudFront + AWS WAF):** https://d3sa9ma9swl1ef.cloudfront.net
- **AWS Amplify Hosting:** https://app.d3hf55z4evyyy4.amplifyapp.com
- **Health Check:** https://d3sa9ma9swl1ef.cloudfront.net/healthz

---

## Documentation Index

* **ML Pipeline & Audit:** [`docs/ML_PIPELINE.md`](docs/ML_PIPELINE.md)
* **Algorithm Benchmark:** [`docs/ALGORITHM_BENCHMARK.md`](docs/ALGORITHM_BENCHMARK.md)
* **Security Review:** [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md)
* **Attack Detector Matrix (16 Detectors):** [`docs/DETECTOR_MATRIX.md`](docs/DETECTOR_MATRIX.md)
* **Docker & LocalStack Setup (Optional):** [`docs/DOCKER_AND_LOCALSTACK_SETUP.md`](docs/DOCKER_AND_LOCALSTACK_SETUP.md)
* **Analysis Notebooks:** [`notebooks/`](notebooks/)

---

## Overview

RAM Antivirus is a multi-tenant cloud security monitoring and incident response platform featuring:

- **16 Modular Attack Detection Engines:** Aligned with MITRE ATT&CK (`DET-BF-01` through `DET-DOS-16`), analyzing AWS CloudTrail API events, IAM changes, storage access, and workload telemetry.
- **PyOD ML Anomaly Ensemble:** Isolation Forest, KNN, and HBOS trained on the 9-dimensional flow schema (NSL-KDD benchmark) with zero target leakage.
- **Multi-Cloud Connectors:** Read-only AWS IAM key/CSV onboarding (`SecurityAudit`) with live CloudTrail, S3, IAM, EC2/VPC, and RDS scanning, plus Google Cloud Platform (GCP) service account integration.
- **Graph-Based Incident Correlation:** Disjoint Set (Union-Find) clustering over 15-minute sliding windows across principals, IPs, and cloud assets to group related findings into attack campaigns.
- **CSPM, CIEM & Compliance Posture:** Automated storage, network, logging, and IAM entitlement checks mapped to CIS AWS Foundations, ISO 27001, SOC 2, and GDPR with CSV/PDF exports.
- **Explainable Remediation Console:** Dry-run change previews, step-by-step execution, one-click rollback, and persistent audit logging.
- **Unified 4-Pillar Risk Engine:** Composite score combining Incidents, ML Anomalies, CSPM, and CIEM posture.
- **Real-Time Alerts & Streaming:** Authenticated WebSocket stream (`/ws/events`), encrypted Gmail SMTP notifications, and Discord/Telegram webhook alerts.
- **Enterprise Auth & Hardening:** Google OAuth 2.0 + email/password login, 30-minute access + 7-day rotating refresh tokens, RBAC (`super_admin`, `admin`, `user`, `analyst`, `viewer`), Fernet credential encryption, and SlowAPI rate limiting.

---

## Project Structure

```
Industry-project-AI-driven-Cloud-monitoring-platform-/
├── run.bat                          ← Windows one-click launcher (Backend + Frontend)
├── Dockerfile                       ← Multi-stage production build (Frontend + FastAPI)
├── backend/
│   ├── main.py                      ← FastAPI gateway (RBAC, SlowAPI, WebSocket, REST API)
│   ├── run_server.py                ← Uvicorn server entrypoint
│   ├── train_model.py               ← PyOD ML ensemble training script
│   ├── schema_postgresql.sql        ← PostgreSQL schema (Supabase / RDS / Aurora)
│   ├── requirements.txt
│   ├── engines/
│   │   ├── detectors/               ← 16 MITRE ATT&CK detection engines
│   │   ├── cloud_connector.py       ← Live AWS / GCP connector, CSPM & CIEM scanner
│   │   ├── correlation_engine.py    ← Graph clustering & multi-stage incident synthesis
│   │   ├── ml_engine.py             ← 9D flow feature extraction & PyOD ensemble scoring
│   │   ├── risk_engine.py           ← 4-pillar risk calculation & trend history
│   │   ├── remediation_engine.py    ← Safe dry-runs, remediation playbooks & rollbacks
│   │   ├── compliance_engine.py     ← CIS / ISO 27001 / SOC 2 / GDPR evaluations
│   │   ├── asset_engine.py          ← Cloud asset inventory & finding correlation
│   │   ├── vulnerability_engine.py  ← Dependency & CVE advisory matching
│   │   ├── alert_engine.py          ← Encrypted Gmail SMTP & webhook notifications
│   │   ├── auth_engine.py           ← Bcrypt, JWT + rotating refresh tokens, Google OAuth
│   │   └── db.py                    ← PostgreSQL / SQLite persistence & Fernet encryption
│   ├── models/                      ← Trained PyOD models & training metadata
│   ├── simulator/                   ← Demo telemetry & 16-scenario verification suite
│   └── tests/                       ← Unit, integration, RBAC, and E2E tests (pytest)
├── frontend/
│   ├── index.html
│   ├── vite.config.js               ← Vite build with production source maps
│   ├── public/
│   │   ├── robots.txt               ← Search engine crawl rules
│   │   └── sitemap.xml              ← XML sitemap for Google indexing
│   └── src/
│       ├── App.jsx                  ← Main shell, lazy-loaded tabs, WebSocket & Axios setup
│       ├── config.js                ← Environment-aware API & WebSocket URL routing
│       └── components/
│           ├── LandingPage.jsx      ← Product landing page, enquiry form & WhatsApp CTA
│           ├── ThreatsPage.jsx      ← Interactive 16-threat coverage catalog
│           ├── LoginPage.jsx        ← Email/password, Google Sign-In & Demo quick login
│           ├── OverviewTab.jsx      ← Posture summary, event timeline, onboarding banner
│           ├── AlertsIncidentsTab.jsx ← Findings, correlated incidents & CVE tracker
│           ├── ComplianceTab.jsx    ← Cloud safety checks & audit standard exports
│           ├── RiskScoreTab.jsx     ← 4-pillar risk score & trend breakdown
│           ├── RemediationTab.jsx   ← Dry-run playbooks & rollback console
│           ├── DataSourcesTab.jsx   ← AWS / GCP / Azure Cloud Connectors
│           ├── WorkspaceSettingsTab.jsx ← Theme, Gmail/webhook alerts & account settings
│           ├── UserManagementTab.jsx ← Tenant user & role management
│           ├── SuperAdminConsole.jsx ← Platform-wide tenant administration
│           └── ui/OnboardingTour.jsx ← Interactive guided tour for new workspaces
├── docs/                            ← ML, benchmark, detector matrix & security docs
└── tests/cloud_security_tests/      ← Live AWS CloudTrail attack verification scripts
```

---

## Local Development Setup

### Prerequisites

- **Python 3.10+**
- **Node.js 18+ / npm**
- **Environment variables:** Copy `.env.example` to `backend/.env` and configure `DATABASE_URL`, `JWT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and optional SMTP settings (`SMTP_HOST`, `SMTP_PORT`, `ALERT_EMAIL_FROM`, `ALERT_EMAIL_PASS`).

### Option 1: One-Click Windows Launcher (`run.bat`)

```cmd
run.bat
```

`run.bat` automatically checks Python and Node.js, verifies backend dependencies and database seed accounts, opens **2 terminal windows** (**Backend API** on `http://localhost:8000` and **Frontend UI** on `http://localhost:5173`), and launches your browser.

### Option 2: Manual Start (2 Terminals)

**Terminal 1 — Backend API (`http://localhost:8000`):**

```bash
cd backend
pip install -r requirements.txt
python -m uvicorn main:app --host 0.0.0.0 --port 8000
```

**Terminal 2 — Frontend UI (`http://localhost:5173`):**

```bash
cd frontend
npm install
npm run dev
```

Open **`http://localhost:5173/`** in your browser. *(Local Swagger API docs are available at `http://localhost:8000/docs` when `ENV` is not `production`.)*

---

## Docker Setup (Single-Container Production Image)

```bash
docker build -t ram-antivirus .
docker run -p 8000:8000 --env-file backend/.env -e ENV=production ram-antivirus
```

---

## AWS Production Architecture & Security (`ap-southeast-2`)

- **Frontend & Global CDN (Amazon S3 + CloudFront):** `https://d3sa9ma9swl1ef.cloudfront.net` serves `frontend/dist` from private S3 (`ram-antivirus-cloud-774583833149`, Block Public Access enabled) via Origin Access Control (OAC) and proxies `/api/*`, `/ws/*`, and `/healthz` to the ALB.
- **Amplify Hosting:** `https://app.d3hf55z4evyyy4.amplifyapp.com` serves the frontend and rewrites `/api/*` and `/healthz` through CloudFront.
- **Edge Firewall (AWS WAF):** `ram-antivirus-waf` attached to CloudFront (`AWSManagedRulesCommonRuleSet`, `AWSManagedRulesKnownBadInputsRuleSet`, and a 1,000 req/5-min IP rate limit).
- **Load Balancing & Origin Lockdown:** `ram-antivirus-alb` forwards only requests carrying the secret `X-Origin-Verify` header from CloudFront; direct ALB requests return `403 Forbidden`.
- **Compute (ECS Fargate + ECR + CodeBuild):** `ram-antivirus-service` (`ram-antivirus-cluster`) runs the FastAPI + PyOD ML backend in a security group accepting port `8000` only from `ram-antivirus-alb`, with health checks on `/healthz`.
- **Secrets & Database:** Runtime secrets (`DATABASE_URL`, `JWT_SECRET`, `GOOGLE_CLIENT_SECRET`, SMTP credentials, `SUPER_ADMIN_PASSWORD`) are stored as `SecureString` parameters in **AWS SSM Parameter Store** (`/ram-antivirus/prod/*`); PostgreSQL persistence runs on Supabase.
- **Production API Hardening:** Setting `ENV=production` disables `/docs`, `/redoc`, and `/openapi.json`.

---


```text
admin        / admin123   → Platform Admin (live cloud monitoring)
ramantivirus / admin123   → Platform Admin (live cloud monitoring)
demo         / demo123    → Demo Analyst (interactive 16-detector simulation showcase)
superadmin   / <env>      → Super Admin (uses SUPER_ADMIN_PASSWORD from backend/.env)
```

---

## API Quick Reference

| Endpoint                   | Method   | Auth   | Purpose                                            |
| -------------------------- | -------- | ------ | -------------------------------------------------- |
| `/healthz`               | `GET`  | Public | Liveness & container health check                  |
| `/api/auth/login`        | `POST` | Public | Email/username login (returns JWT + refresh token) |
| `/api/auth/google`       | `POST` | Public | Google OAuth 2.0 ID token sign-in                  |
| `/api/auth/refresh`      | `POST` | Public | Rotate refresh token & issue new access token      |
| `/api/public/enquiry`    | `POST` | Public | Landing page enquiry & demo request (rate-limited) |
| `/api/dashboard/summary` | `GET`  | JWT    | Cloud connectivity, threat & posture overview      |
| `/api/events`            | `GET`  | JWT    | Live CloudTrail & normalized telemetry events      |
| `/api/cspm/scan`         | `GET`  | JWT    | Cloud Security Posture Management findings         |
| `/api/ciem/scan`         | `GET`  | JWT    | IAM Entitlement & privilege risk audit             |
| `/api/findings`          | `GET`  | JWT    | Security findings across all 16 detectors          |
| `/api/incidents`         | `GET`  | JWT    | Correlated multi-stage attack campaigns            |
| `/api/compliance/audit`  | `GET`  | JWT    | CIS / ISO 27001 / SOC 2 / GDPR control posture     |
| `/api/risk/score`        | `GET`  | JWT    | Unified 4-pillar composite risk score              |
| `/api/cloud/connect`     | `POST` | JWT    | Connect AWS IAM credentials (`SecurityAudit`)    |
| `/ws/events`             | `WS`   | Token  | Real-time authenticated telemetry WebSocket        |

---

## Automated Test Suite

```bash
cd backend
python -m pytest tests/ -v
```

For live AWS CloudTrail verification scripts, see [`tests/cloud_security_tests/README.md`](tests/cloud_security_tests/README.md).

---

## CloudTrail Telemetry Verification UI & Scripts

### Standalone Verification UI (`http://localhost:8090`)

Launch the standalone verification console to inspect and send authentic **AWS CloudTrail v1.08 `Records[]`** payloads to CloudFront, Amplify, or your local backend:

```bash
cd tests
python threat_verifier_ui.py
```

### Individual CLI Verification Scripts

```bash
cd tests/cloud_security_tests
python test_brute_force.py
python test_privilege_escalation.py
python test_defense_tampering.py
python test_s3_exfiltration.py
python test_cryptomining.py
python test_reconnaissance.py
```

To target your local backend instead of the default deployed URL (PowerShell):

```powershell
cd tests/cloud_security_tests
$env:RAM_PLATFORM_URL="http://localhost:8000"
python test_brute_force.py
```
