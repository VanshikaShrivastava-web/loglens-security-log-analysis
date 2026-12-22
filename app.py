"""LogLens Flask Web Application with Async Job Queue & Demo Mode."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import smtplib
import sqlite3
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from flask import Flask, jsonify, render_template, request, session, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash
from starter.core import analyze_stream, load_fixture

app = Flask(__name__, template_folder="web")
app.config["SECRET_KEY"] = "loglens-development-session-key"
DB_PATH = Path(__file__).resolve().parent / "loglens.db"
SIGNATURES_PATH = Path(__file__).resolve().parent / "signatures.json"
executor = ThreadPoolExecutor(max_workers=2)
JOBS = {}
JOBS_LOCK = threading.Lock()


def get_db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with get_db() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user'
            )
            """
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO users (name, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            (
                "Admin",
                "admin@loglens.io",
                generate_password_hash("Admin@123"),
                "admin",
            ),
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                subject TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_settings (
                recipient_email TEXT NOT NULL,
                min_severity TEXT NOT NULL DEFAULT 'high',
                enabled INTEGER NOT NULL DEFAULT 1,
                smtp_host TEXT NOT NULL DEFAULT '',
                smtp_port INTEGER NOT NULL DEFAULT 587,
                smtp_user TEXT NOT NULL DEFAULT '',
                smtp_pass TEXT NOT NULL DEFAULT ''
            )
            """
        )
        connection.execute(
            """
            INSERT INTO alert_settings (recipient_email, min_severity, enabled)
            SELECT 'soc-alerts@loglens.io', 'high', 1
            WHERE NOT EXISTS (SELECT 1 FROM alert_settings)
            """
        )


def public_user(row):
    return {"id": row["id"], "name": row["name"], "email": row["email"], "role": row["role"]}


def admin_required():
    """Return a 401/403 response when the current session is not an admin."""
    user_id = session.get("user_id")
    if user_id is None:
        return jsonify({"error": "Authentication required"}), 401
    with get_db() as connection:
        row = connection.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        session.clear()
        return jsonify({"error": "Authentication required"}), 401
    if row["role"] != "admin":
        return jsonify({"error": "Administrator access required"}), 403
    return None


def read_signatures():
    with SIGNATURES_PATH.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_signatures(signatures):
    temporary_path = SIGNATURES_PATH.with_suffix(".json.tmp")
    with temporary_path.open("w", encoding="utf-8") as handle:
        json.dump(signatures, handle, indent=2)
        handle.write("\n")
    temporary_path.replace(SIGNATURES_PATH)


SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def get_alert_settings():
    with get_db() as connection:
        return connection.execute("SELECT * FROM alert_settings LIMIT 1").fetchone()


def dispatch_alert(job_id, report, test=False):
    """Send or simulate an alert without allowing notification failures to fail analysis."""
    settings = get_alert_settings()
    if settings is None or (not test and not settings["enabled"]):
        return None
    detections = [
        detection
        for event in report.get("flagged_events", [])
        for detection in event.get("detections", [])
    ]
    if not test:
        minimum = SEVERITY_RANK.get(settings["min_severity"], 3)
        matching = [d for d in detections if SEVERITY_RANK.get(d.get("severity", "low"), 1) >= minimum]
        if not matching:
            return None
        severity = max(matching, key=lambda d: SEVERITY_RANK.get(d.get("severity", "low"), 1)).get("severity", "high")
        subject = f"LogLens threat alert: {len(matching)} {severity} detections"
        body = f"LogLens detected {len(matching)} threat indicators in analysis job {job_id}.\n"
    else:
        severity = "high"
        subject = "LogLens test threat notification"
        body = "This is a test notification from the LogLens threat alert pipeline.\n"

    status = "Dispatched (Simulated SMTP)"
    smtp_configured = settings["smtp_host"] and settings["smtp_user"] and settings["smtp_pass"]
    if smtp_configured:
        try:
            message = EmailMessage()
            message["Subject"] = subject
            message["From"] = settings["smtp_user"]
            message["To"] = settings["recipient_email"]
            message.set_content(body)
            with smtplib.SMTP(settings["smtp_host"], int(settings["smtp_port"]), timeout=10) as smtp:
                smtp.starttls()
                smtp.login(settings["smtp_user"], settings["smtp_pass"])
                smtp.send_message(message)
            status = "Dispatched (SMTP)"
        except Exception as exc:
            status = f"Failed: {type(exc).__name__}"

    with get_db() as connection:
        cursor = connection.execute(
            """
            INSERT INTO alerts (job_id, recipient, subject, severity, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (job_id, settings["recipient_email"], subject, severity, status, datetime.now(timezone.utc).isoformat()),
        )
        alert_id = cursor.lastrowid
    return {"id": alert_id, "job_id": job_id, "recipient": settings["recipient_email"], "subject": subject, "severity": severity, "status": status}


init_db()

GEO_PREFIX_MAP = {
    "192.0.2.": {"country": "United States", "code": "US"},
    "198.51.100.": {"country": "Germany", "code": "DE"},
    "203.0.113.": {"country": "Japan", "code": "JP"},
}

def lookup_geo(ip):
    for prefix, info in GEO_PREFIX_MAP.items():
        if ip.startswith(prefix):
            return info
    return {"country": "Unknown / Private", "code": "XX"}

def enrich_with_geo(report):
    country_counts = {}
    for attacker in report["summary"]["top_attackers"]:
        geo = lookup_geo(attacker["ip"])
        attacker["country"] = geo["country"]
        attacker["code"] = geo["code"]
        country_counts[geo["country"]] = country_counts.get(geo["country"], 0) + attacker["count"]
    report["summary"]["geo_breakdown"] = [
        {"country": k, "count": v}
        for k, v in sorted(country_counts.items(), key=lambda x: x[1], reverse=True)
    ]
    return report

def _run_analysis_job(job_id, temp_path):
    try:
        with open(temp_path, "r", encoding="utf-8", errors="ignore") as f:
            report = analyze_stream(f)
        report = enrich_with_geo(report)
        report["job"]["id"] = job_id
        with JOBS_LOCK:
            JOBS[job_id] = {"status": "completed", "report": report}
        dispatch_alert(job_id, report)
    except Exception as exc:
        with JOBS_LOCK:
            JOBS[job_id] = {"status": "failed", "error": str(exc)}
    finally:
        Path(temp_path).unlink(missing_ok=True)


@app.route("/api/signup", methods=["POST"])
def signup():
    payload = request.get_json(silent=True) or {}
    name = str(payload.get("name", "")).strip()
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    if not name or not email or len(password) < 8:
        return jsonify({"error": "Name, email, and a password of at least 8 characters are required"}), 400

    try:
        with get_db() as connection:
            cursor = connection.execute(
                "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)",
                (name, email, generate_password_hash(password), "user"),
            )
            user_id = cursor.lastrowid
            row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    except sqlite3.IntegrityError:
        return jsonify({"error": "An account with that email already exists"}), 409

    session["user_id"] = user_id
    return jsonify({"user": public_user(row)}), 201


@app.route("/api/login", methods=["POST"])
def login():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    with get_db() as connection:
        row = connection.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if row is None or not check_password_hash(row["password_hash"], password):
        return jsonify({"error": "Invalid email or password"}), 401
    session["user_id"] = row["id"]
    return jsonify({"user": public_user(row)})


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"status": "logged_out"})


@app.route("/api/me", methods=["GET"])
def me():
    user_id = session.get("user_id")
    if user_id is None:
        return jsonify({"authenticated": False, "user": None})
    with get_db() as connection:
        row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        session.clear()
        return jsonify({"authenticated": False, "user": None})
    return jsonify({"authenticated": True, "user": public_user(row)})


@app.route("/api/admin/signatures", methods=["GET"])
def admin_signatures():
    denied = admin_required()
    if denied:
        return denied
    return jsonify({"signatures": read_signatures()})


@app.route("/api/admin/signatures", methods=["POST"])
def add_admin_signature():
    denied = admin_required()
    if denied:
        return denied
    payload = request.get_json(silent=True) or {}
    rule = {
        "id": str(payload.get("id", "")).strip(),
        "name": str(payload.get("name", "")).strip(),
        "type": str(payload.get("type", "")).strip(),
        "severity": str(payload.get("severity", "")).strip().lower(),
        "pattern": str(payload.get("pattern", "")),
    }
    if not all(rule.values()) or rule["severity"] not in {"low", "medium", "high", "critical"}:
        return jsonify({"error": "id, name, type, severity, and pattern are required"}), 400
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,64}", rule["id"]):
        return jsonify({"error": "Rule id must contain only letters, numbers, underscores, or hyphens"}), 400
    try:
        re.compile(rule["pattern"])
    except re.error as exc:
        return jsonify({"error": f"Invalid regular expression: {exc.msg}"}), 400
    signatures = read_signatures()
    if any(existing.get("id") == rule["id"] for existing in signatures):
        return jsonify({"error": "A rule with that id already exists"}), 409
    signatures.append(rule)
    write_signatures(signatures)
    return jsonify({"signature": rule}), 201


@app.route("/api/admin/signatures/<rule_id>", methods=["DELETE"])
def delete_admin_signature(rule_id):
    denied = admin_required()
    if denied:
        return denied
    signatures = read_signatures()
    remaining = [signature for signature in signatures if signature.get("id") != rule_id]
    if len(remaining) == len(signatures):
        return jsonify({"error": "Signature not found"}), 404
    write_signatures(remaining)
    return jsonify({"status": "deleted", "id": rule_id})


@app.route("/api/admin/users", methods=["GET"])
def admin_users():
    denied = admin_required()
    if denied:
        return denied
    with get_db() as connection:
        rows = connection.execute("SELECT id, name, email, role FROM users ORDER BY id DESC").fetchall()
    return jsonify({"users": [public_user(row) for row in rows]})


@app.route("/api/admin/jobs", methods=["GET"])
def admin_jobs():
    denied = admin_required()
    if denied:
        return denied
    with JOBS_LOCK:
        jobs = [
            {"id": job_id, "status": value.get("status"), "report": value.get("report")}
            for job_id, value in reversed(list(JOBS.items()))
        ]
    return jsonify({"jobs": jobs[:50]})


@app.route("/api/admin/alerts", methods=["GET"])
def admin_alerts():
    denied = admin_required()
    if denied:
        return denied
    with get_db() as connection:
        rows = connection.execute(
            "SELECT id, job_id, recipient, subject, severity, status, created_at FROM alerts ORDER BY id DESC LIMIT 50"
        ).fetchall()
        settings = connection.execute("SELECT * FROM alert_settings LIMIT 1").fetchone()
    return jsonify({
        "alerts": [dict(row) for row in rows],
        "settings": {
            "recipient_email": settings["recipient_email"],
            "min_severity": settings["min_severity"],
            "enabled": bool(settings["enabled"]),
            "smtp_host": settings["smtp_host"],
            "smtp_port": settings["smtp_port"],
            "smtp_user": settings["smtp_user"],
        },
    })


@app.route("/api/admin/alert-settings", methods=["POST"])
def update_alert_settings():
    denied = admin_required()
    if denied:
        return denied
    payload = request.get_json(silent=True) or {}
    recipient = str(payload.get("recipient_email", "")).strip()
    minimum = str(payload.get("min_severity", "high")).lower().strip()
    if not recipient or minimum not in SEVERITY_RANK:
        return jsonify({"error": "A recipient email and valid minimum severity are required"}), 400
    try:
        port = int(payload.get("smtp_port", 587))
    except (TypeError, ValueError):
        return jsonify({"error": "SMTP port must be a number"}), 400
    if not 1 <= port <= 65535:
        return jsonify({"error": "SMTP port must be between 1 and 65535"}), 400
    with get_db() as connection:
        connection.execute(
            """
            UPDATE alert_settings
            SET recipient_email = ?, min_severity = ?, enabled = ?, smtp_host = ?, smtp_port = ?, smtp_user = ?, smtp_pass = ?
            """,
            (
                recipient,
                minimum,
                1 if payload.get("enabled", True) else 0,
                str(payload.get("smtp_host", "")).strip(),
                port,
                str(payload.get("smtp_user", "")).strip(),
                str(payload.get("smtp_pass", "")),
            ),
        )
    return jsonify({"status": "saved"})


@app.route("/api/admin/test-alert", methods=["POST"])
def send_test_alert():
    denied = admin_required()
    if denied:
        return denied
    alert = dispatch_alert("test-alert", {"flagged_events": []}, test=True)
    return jsonify({"alert": alert})

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/dashboard")
def dashboard_page():
    return render_template("dashboard.html")


@app.route("/upload-logs")
def upload_logs_page():
    return render_template("upload-logs.html")


@app.route("/log-analysis")
def log_analysis_page():
    return render_template("log-analysis.html")


@app.route("/threat-detection")
def threat_detection_page():
    return render_template("threat-detection.html")


@app.route("/geoip-map")
def geoip_map_page():
    return render_template("geoip-map.html")


@app.route("/reports")
def reports_page():
    return render_template("reports.html")


@app.route("/page.css")
def page_css():
    return send_from_directory("web", "page.css", mimetype="text/css")


@app.route("/page.js")
def page_js():
    return send_from_directory("web", "page.js", mimetype="application/javascript")

@app.route("/api/demo", methods=["GET"])
def load_demo():
    fixture_files = [
        f for f in Path("fixtures").iterdir()
        if f.is_file() and f.suffix in {".log", ".txt"}
    ]
    if not fixture_files:
        return jsonify({"error": "No demo fixture found"}), 404
    raw_log = load_fixture(f"fixtures/{fixture_files[0].name}")
    report = enrich_with_geo(analyze_stream(raw_log.splitlines()))
    return jsonify({"status": "completed", "report": report})


@app.route("/api/health", methods=["GET"])
def health_check():
    """Provide a lightweight readiness check for the dashboard status control."""
    try:
        with get_db() as connection:
            connection.execute("SELECT 1").fetchone()
        return jsonify({"status": "online"})
    except sqlite3.Error:
        return jsonify({"status": "offline", "error": "Database unavailable"}), 503

@app.route("/api/upload", methods=["POST"])
def upload_log():
    if "file" not in request.files or not request.files["file"].filename:
        return jsonify({"error": "No log file provided"}), 400

    uploaded = request.files["file"]
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".log")
    uploaded.save(tmp.name)
    tmp.close()

    job_id = str(uuid.uuid4())
    with JOBS_LOCK:
        JOBS[job_id] = {"status": "processing", "report": None}

    executor.submit(_run_analysis_job, job_id, tmp.name)
    return jsonify({"job_id": job_id, "status": "processing"}), 202

@app.route("/api/status/<job_id>", methods=["GET"])
def job_status(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)

if __name__ == "__main__":
    app.run(debug=True, port=5000)
