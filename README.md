# LogLens — Simplified Security Log Analysis

A lightweight SIEM-lite web dashboard built with Python, Flask, and Chart.js to stream, parse, and analyze Apache/Nginx server logs (`Common` and `Combined` formats) for cyber-attack patterns.

## Features
- **Streaming Parser (`starter/core.py`):** Extracts IP, UTC timestamp, HTTP method, target path, status code, bytes, and user-agent while quarantining malformed rows without crashing.
- **Threat Detection (`signatures.json`):** Single-pass URL decoding (`urllib.parse.unquote`) prior to regex matching for SQL Injection (`sqli`), Cross-Site Scripting (`xss`), Directory Traversal (`traversal`), plus sliding-window `401` Brute-Force detection ($\ge 3$ attempts within 60 seconds).
- **Async Job Queue (`app.py`):** Handles large log uploads via background `ThreadPoolExecutor` workers with UUID job status polling (`/api/upload` $\rightarrow$ `/api/status/<job_id>`).
- **Interactive Dashboard (`web/index.html`):** Includes one-click **Load Demo Log**, **Attacks per Hour** timeline chart, GeoIP country breakdown, Top Attackers table, and JSON report export.

## Local Setup & Running Tests
```bash
pip install -r requirements.txt
python -m unittest discover -s tests -v
python app.py