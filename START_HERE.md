# LogLens - Simplified Security Log Analysis — student resource pack

LogLens is an automated log analysis tool that parses server logs (Apache/Nginx) to detect attack patterns like SQL injection and brute force. This project focuses on regex-based pattern matching, large file processing, and data visualization.

## What you receive
Small fictional fixtures, implementation contracts, a starter module, and acceptance criteria. This is a starting kit, not a completed application. No services or paid accounts are needed to inspect these resources. All names, logs, addresses, and events are fictional. Dates use UTC.

## Build tasks
Stream log lines; support both Common and Combined formats; URL-decode the request target once before signatures; quarantine malformed rows; aggregate detections and time buckets. Implement async upload status and export.

## Suggested workflow
1. Read PROJECT_BRIEF.md and RESOURCE_GUIDE.md.
2. Inspect fixture formats and implement the core in starter/core.py.
3. Test the acceptance scenarios before connecting your UI and persistence.
4. Implement the remaining services and document your setup. Optional real integrations need their own configuration and current provider documentation.

## Run the starter check
Python 3.10+; no packages required. From this folder run `python3 -m unittest discover -s tests -v`. The starter deliberately leaves project logic for you; the initial check confirms only fixture loading.

## Completion
Deliver source code, reproducible setup, a working local demo, tests, architecture/threat model, and a report explaining remaining limitations. No instructor material or image files are included.
