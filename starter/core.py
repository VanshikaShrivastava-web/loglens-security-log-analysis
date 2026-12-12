"""LogLens core streaming parser, threat detector, and aggregator."""
from collections import defaultdict, deque
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from urllib.parse import unquote
import uuid

ROOT = Path(__file__).resolve().parents[1]

# Supports both Combined (with referer & user-agent) and Common (CLF) formats
LOG_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?$'
)

def load_fixture(relative_path):
    path = (ROOT / relative_path).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("Path outside project")
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else text

def _load_compiled_signatures(signatures_path="signatures.json"):
    raw_sigs = load_fixture(signatures_path)
    return [
        {
            "id": item["id"],
            "regex": re.compile(item["pattern"]),
            "severity": item["severity"],
        }
        for item in raw_sigs
    ]

def _parse_log_timestamp(raw_time):
    """Convert Apache/Nginx timestamp (e.g., 10/Oct/2026:13:55:36 +0000) to UTC datetime."""
    dt = datetime.strptime(raw_time, "%d/%b/%Y:%H:%M:%S %z")
    return dt.astimezone(timezone.utc)

def parse_log_line(line):
    """Parse a single Common or Combined log line. Returns dict or None if malformed."""
    match = LOG_LINE_RE.match(line.strip())
    if not match:
        return None

    data = match.groupdict()
    try:
        utc_dt = _parse_log_timestamp(data["time"])
        status_code = int(data["status"])
        byte_count = 0 if data["bytes"] == "-" else int(data["bytes"])
    except ValueError:
        return None

    return {
        "ip": data["ip"],
        "time": utc_dt.isoformat(),
        "method": data["method"],
        "target": data["target"],
        "status": status_code,
        "bytes": byte_count,
        "user_agent": data["user_agent"],  # None for CLF
    }

def process_record(record, compiled_signatures=None):
    """Validate and inspect a single parsed record against attack signatures."""
    if compiled_signatures is None:
        compiled_signatures = _load_compiled_signatures()

    decoded_target = unquote(record["target"])
    detections = []

    for sig in compiled_signatures:
        if sig["regex"].search(decoded_target):
            detections.append({
                "type": sig["id"],
                "severity": sig["severity"],
            })

    enriched = dict(record)
    enriched["decoded_target"] = decoded_target
    enriched["detections"] = detections
    return enriched

def analyze_stream(lines, brute_force_threshold=3, window_seconds=60):
    """Stream log lines, quarantine malformed rows, detect attacks, and aggregate metrics."""
    compiled_sigs = _load_compiled_signatures()

    job_id = str(uuid.uuid4())
    lines_processed = 0
    malformed_count = 0
    quarantined = []
    flagged_events = []
    attacks_per_hour = defaultdict(int)
    ip_attack_counts = defaultdict(int)
    ip_attack_types = defaultdict(set)
    recent_401s = defaultdict(deque)

    for line_no, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            continue
        lines_processed += 1

        parsed = parse_log_line(raw_line)
        if parsed is None:
            malformed_count += 1
            quarantined.append({"line_number": line_no, "raw": raw_line.rstrip("\r\n")})
            continue

        enriched = process_record(parsed, compiled_sigs)
        event_dt = datetime.fromisoformat(enriched["time"])
        hour_bucket = event_dt.strftime("%Y-%m-%dT%H:00:00Z")

        # Sliding 60-second window check for 401 Brute Force
        if enriched["status"] == 401:
            ip = enriched["ip"]
            window = recent_401s[ip]
            window.append(event_dt)
            while window and (event_dt - window[0]).total_seconds() > window_seconds:
                window.popleft()
            if len(window) >= brute_force_threshold:
                enriched["detections"].append({
                    "type": "brute_force",
                    "severity": "high",
                })

        if enriched["detections"]:
            flagged_events.append(enriched)
            attacks_per_hour[hour_bucket] += len(enriched["detections"])
            ip_attack_counts[enriched["ip"]] += len(enriched["detections"])
            for det in enriched["detections"]:
                ip_attack_types[enriched["ip"]].add(det["type"])

    top_attackers = [
        {
            "ip": ip,
            "count": count,
            "types": sorted(ip_attack_types[ip]),
        }
        for ip, count in sorted(ip_attack_counts.items(), key=lambda x: x[1], reverse=True)
    ]

    return {
        "job": {
            "id": job_id,
            "status": "completed",
            "lines_processed": lines_processed,
            "malformed_count": malformed_count,
        },
        "summary": {
            "total_flagged_events": len(flagged_events),
            "attacks_per_hour": dict(sorted(attacks_per_hour.items())),
            "top_attackers": top_attackers,
        },
        "flagged_events": flagged_events,
        "quarantined": quarantined,
    }