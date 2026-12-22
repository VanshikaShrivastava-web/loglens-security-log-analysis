# LogLens — Security Log Intelligence

[![Live Demo](https://img.shields.io/badge/Live_Demo-Render-46E3B7?style=for-the-badge&logo=render&logoColor=000)](https://loglens-security-log-analysis-pn5u.onrender.com)
[![Portfolio](https://img.shields.io/badge/Portfolio-GitHub_Pages-2563EB?style=for-the-badge&logo=github)](https://vanshikashrivastava-web.github.io/loglens-security-log-analysis/)
[![Research Paper](https://img.shields.io/badge/Research_Paper-IEEE_Style-0b0f26?style=for-the-badge&logo=markdown)](RESEARCH_PAPER.md)

LogLens is a lightweight SIEM-style web application for turning Apache/Nginx access logs into actionable security telemetry. It combines a Python/Flask API, streaming parsing, regex threat signatures, background analysis jobs, interactive charts, GeoIP context, authentication, administration, and email alert workflows.

## Overview and architecture

```text
Browser dashboard
      │
      ├── Flask pages and JSON API
      │       ├── SQLite authentication, users, jobs, and alerts
      │       ├── ThreadPoolExecutor background queue
      │       └── SMTP or simulated notification dispatch
      │
      └── starter/core.py
              ├── Common/Combined Apache log parser
              ├── URL decoding with urllib.parse.unquote
              ├── Regex signature detection
              ├── Sliding-window 401 brute-force correlation
              └── Timeline, attacker, quarantine, and GeoIP aggregates
```

### Processing pipeline

- **Streaming parser:** Processes one log record at a time with bounded per-record memory, extracting IP, timestamp, method, target, status, bytes, and user-agent. Malformed rows are quarantined instead of terminating the job.
- **URL evasion decoder:** URL targets are decoded before detection so encoded attack paths can still match signatures.
- **Regex detection engine:** Rules in [signatures.json](signatures.json) detect SQL injection, XSS, and directory traversal. Admins can add validated custom rules.
- **Brute-force correlation:** Repeated HTTP 401 responses from one IP are correlated in a sliding 60-second window; three or more attempts create a brute-force detection.
- **Async job queue:** Uploaded files are written to a temporary file and analyzed by `ThreadPoolExecutor` workers. Clients receive a UUID and poll `/api/status/<job_id>`.
- **Aggregations:** Completed reports include an attack timeline, flagged events, top attacking IPs, threat vectors, malformed-row quarantine, and fixture-based GeoIP context.

## Features

1. Log file upload for `.log` and `.txt` files.
2. Python Common Log Format and Combined Log Format parser.
3. SQL injection detection.
4. Cross-site scripting (XSS) detection.
5. Directory traversal detection.
6. Sliding-window brute-force detection.
7. Attack timeline with Chart.js.
8. GeoIP map with Leaflet and OpenStreetMap tiles.
9. Streaming/temporary-file processing for large uploads.
10. Background job queue with status polling.
11. Load Demo Log workflow.
12. JSON report export.
13. Login and Signup authentication with SQLite and hashed passwords.

Additional platform features include the Admin Panel, custom signature management, registered analyst and job views, Email Threat Alerts, and a responsive Cyber Neon UI.

## Multi-page routes

| Route | Purpose |
|---|---|
| `/` | Full landing page and security console |
| `/dashboard` | Dashboard overview and demo KPIs |
| `/upload-logs` | Upload a server log and poll its analysis job |
| `/log-analysis` | Review telemetry metrics and attacks per hour |
| `/threat-detection` | Review flagged security events |
| `/geoip-map` | Explore top attacking IP origins on the world map |
| `/reports` | View and export the latest JSON report |

## Authentication and administration

The application creates `loglens.db` on startup and seeds a default administrator if one does not already exist:

```text
Email:    admin@loglens.io
Password: Admin@123
Role:     admin
```

Authentication uses Flask sessions and Werkzeug password hashing. Admin-only APIs include `GET/POST /api/admin/signatures`, `DELETE /api/admin/signatures/<rule_id>`, `GET /api/admin/users`, `GET /api/admin/jobs`, `GET /api/admin/alerts`, `POST /api/admin/alert-settings`, and `POST /api/admin/test-alert`.

## Email Threat Alerts

When an analysis completes, detections at or above the configured minimum severity can create an alert. If SMTP host, user, and password are configured, LogLens sends through `smtplib`. Otherwise the alert is recorded as:

```text
Dispatched (Simulated SMTP)
```

## API workflow

```text
GET  /api/demo
POST /api/upload       → { job_id, status }
GET  /api/status/<id>  → processing/completed/failed report
```

Reports contain `job`, `summary`, `flagged_events`, and `quarantined` data. The demo uses the first `.log` or `.txt` fixture found in [fixtures/](fixtures/).

## Quickstart

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000> in a browser, then run:

```bash
pytest
```

The standard-library fallback is `python -m unittest discover -s tests -v`.

## Demo and simulation notes

- Bundled fixtures are synthetic examples for development and demonstration.
- GeoIP uses fictional/documentation IP ranges and a local prefix lookup; it is not real-world geolocation.
- SMTP is simulated until valid SMTP settings are configured in the Admin Panel.
- Recent jobs are kept in process memory; production deployments should use a persistent queue and job store such as Celery/Redis.
- Change the development `SECRET_KEY` and default admin password before deploying outside a local/demo environment.
