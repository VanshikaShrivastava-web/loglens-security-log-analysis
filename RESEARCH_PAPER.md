# LogLens: Real-Time Web Security Log Intelligence and SIEM-Lite Analysis

**Vanshika Shrivastava**  
*Independent Software and Security Systems Research*  
December 2026

## Abstract

LogLens is a local-first security log intelligence platform that transforms Apache and Nginx access logs into structured security telemetry. The system combines a streaming Common/Combined Log Format parser, malformed-row quarantine, canonical URL decoding, regular-expression threat signatures, sliding-window brute-force correlation, asynchronous analysis jobs, GeoIP context, role-based administration, and alert dispatch. This paper describes the system architecture and evaluates the implementation using synthetic workloads of 10,000, 100,000, and 500,000 Combined log records. The benchmark processes 10,000 lines in 1.868 s, 100,000 lines in 16.908 s, and 500,000 lines in 79.066 s, with measured throughputs of 5,352, 5,914, and 6,324 lines/s, respectively. A labeled 1,000-line validation sample produces 265 true positives, zero false positives, 100.00% precision, and 100.00% recall. The results demonstrate stable streaming input behavior and predictable throughput while also showing that the current report-producing analysis path retains aggregate results, causing peak traced memory to increase with workload size.

**Index Terms—** security information and event management, log analysis, streaming parser, threat detection, brute-force correlation, web security, SIEM-lite.

## I. Introduction

Web server access logs contain valuable indicators of reconnaissance, exploitation attempts, and authentication abuse, but raw text is difficult to inspect at operational speed. Conventional log review workflows often require large files to be loaded into memory, separate tools to identify attack patterns, and manual correlation to determine whether repeated events form a meaningful sequence.

LogLens addresses this problem with a compact SIEM-lite workflow. It accepts Apache/Nginx Common and Combined Log Format records, normalizes each record, decodes URL-encoded request targets, applies threat signatures, correlates repeated HTTP 401 responses, and exposes the resulting evidence through a Flask web console. The project is designed for local analysis and demonstration, with SQLite-backed authentication and administration and a simulated SMTP path for environments without mail infrastructure.

This paper makes three contributions:

1. It presents a bounded-input streaming pipeline for parsing and inspecting web access logs.
2. It combines canonical URL decoding, signature matching, and temporal brute-force correlation in one analysis path.
3. It reports reproducible throughput, traced-memory, and labeled detection metrics across three workload sizes.

## II. System Architecture

### A. Streaming Ingestion and Parsing

The parser consumes an iterable of log lines and processes records individually. A compiled expression extracts the client IP, timestamp, HTTP method, request target, status code, byte count, referer, and user agent. Both Common Log Format and Combined Log Format records are accepted. Timestamp conversion normalizes Apache/Nginx timestamps to UTC ISO 8601 values.

Malformed rows are quarantined with their source line number and raw content. This allows analysis to continue when a file contains damaged or nonconforming input. Empty lines are ignored, while non-empty malformed lines count toward processed input and quarantine totals.

### B. URL Normalization and Threat Signatures

Before signature inspection, the request target is URL-decoded once using `urllib.parse.unquote`. The default signature catalog includes:

- SQL injection patterns, including `UNION SELECT` and tautological `OR 1=1` forms;
- Cross-site scripting indicators, including `<script>` tags; and
- Directory traversal sequences containing repeated `../` components.

Each matching signature contributes a detection type and severity to the enriched record. The admin workflow can extend the catalog through validated custom rules represented in `signatures.json`.

### C. Sliding-Window Brute-Force Detection

HTTP 401 responses are grouped by source IP in a 60-second sliding window. When the configured threshold of three attempts is reached, the current record receives a `brute_force` detection with high severity. This design avoids treating a single authentication failure as a brute-force campaign while retaining a lightweight temporal correlation mechanism.

### D. Aggregation and Console Surface

The completed report contains job metadata, total flagged events, attack time buckets, top attacking IPs, flagged records, and quarantined rows. A Flask application exposes upload and polling APIs and renders dashboard, analysis, threat, GeoIP, report, authentication, and administrative views. Background jobs are dispatched through a `ThreadPoolExecutor`; GeoIP values in the demonstration environment are fixture-backed rather than authoritative geolocation.

## III. Experimental Method

### A. Benchmark Implementation

The standalone script `benchmark_loglens.py` imports LogLens functions from `starter.core` and does not import Flask or open the SQLite database. Synthetic records are yielded by a generator, so the benchmark input itself is not materialized as a list. The workload includes normal catalog requests, URL-encoded SQL injection, URL-encoded XSS, URL-encoded directory traversal, repeated 401 brute-force bursts, and malformed rows distributed through each dataset.

For each workload, the script records:

1. lines processed and malformed rows quarantined;
2. wall-clock elapsed time using `time.perf_counter()`;
3. throughput as processed lines divided by elapsed seconds; and
4. peak traced Python memory using `tracemalloc`.

The validation run contains exactly 1,000 labeled records: normal traffic, SQL injection, XSS, traversal, brute-force trigger events, and malformed input. For a brute-force sequence, the third request is labeled positive because it is the event at which LogLens emits the correlation detection.

### B. Environment

The benchmark was executed with the project’s configured Python virtual environment (`.venv`, Python 3.13.5) on the local development workspace. Values below are the exact output from the completed benchmark run and are intended as implementation measurements, not cross-machine performance guarantees.

## IV. Results

### A. Workload Performance

**TABLE I**  
**DATASET PERFORMANCE RESULTS**

| Dataset size | Lines processed | Malformed quarantined | Elapsed (s) | Throughput (lines/s) | Peak traced memory (MB) |
|---:|---:|---:|---:|---:|---:|
| 10,000 | 10,000 | 10 | 1.868 | 5,352 | 1.31 |
| 100,000 | 100,000 | 100 | 16.908 | 5,914 | 8.54 |
| 500,000 | 500,000 | 501 | 79.066 | 6,324 | 42.35 |

Throughput remains in the same order of magnitude across all three datasets and increases from 5,352 lines/s to 6,324 lines/s in this run. The malformed-row counts confirm that the pipeline continues processing rather than terminating on invalid input.

### B. Detection Accuracy

**TABLE II**  
**1,000-LINE LABELED VALIDATION RESULTS**

| Metric | Result |
|---|---:|
| True positives | 265 |
| False positives | 0 |
| Precision | 100.00% |
| Recall | 100.00% |

The validation sample produced 265 correctly detected positive events and no detections on labeled negative records. These values indicate perfect precision and recall for the supplied synthetic validation distribution; they should not be interpreted as a production-world estimate across unknown applications, encodings, or attacker behavior.

## V. Discussion

The benchmark confirms that LogLens can consume a generator-backed workload without first constructing a full synthetic input dataset. The parser performs record-local parsing and detection, which supports bounded working state for the input stream. Throughput is also predictable across the tested sizes, with approximately 5.4–6.3 thousand lines processed per second under the benchmark conditions.

The traced-memory results require a precise interpretation. Peak memory grows from 1.31 MB at 10,000 lines to 42.35 MB at 500,000 lines. The reason is that `analyze_stream()` retains flagged events and quarantined rows in its returned report, in addition to aggregation structures such as attacker counts and time buckets. Therefore, the current implementation provides streaming input and record-local parsing, but the complete report-producing path is not strictly O(1) in total memory. A production-scale deployment seeking strict bounded memory would need a sink-oriented API, externalized report storage, bounded event sampling, or a persistent aggregation backend.

The perfect validation metrics are useful as a regression signal: they verify that the expected encoded signatures and brute-force trigger sequence are recognized while normal and malformed examples remain unflagged. They do not measure evasion resistance, signature quality on real traffic, or false negatives caused by attack variants outside the synthetic catalog.

## VI. Limitations and Security Considerations

The experiment uses deterministic synthetic records and a small signature set. It does not evaluate obfuscated payloads beyond the encoded examples, nested or repeated URL decoding, alternate HTTP methods, distributed brute-force campaigns, IPv6 enrichment, or application-specific benign strings that resemble attack patterns. GeoIP data in the demo is fixture-based and should not be used as authoritative geographic evidence.

The default administrator password and development secret key are suitable only for local demonstration and must be replaced before deployment. SMTP simulation is useful for development but does not establish delivery, authentication, or transport security. Finally, an indicator is evidence for investigation, not proof that a compromise succeeded.

## VII. Conclusion

LogLens demonstrates a focused architecture for turning web access logs into explainable security telemetry. Its generator-fed parser, quarantine behavior, URL-evasion normalization, multi-vector signatures, and sliding-window brute-force correlation produce strong results on the labeled synthetic validation sample. The benchmark records 5,352–6,324 lines/s across 10,000–500,000-line workloads, with exact metrics preserved in this paper. The memory measurements also identify the key engineering boundary: input handling is streaming, while the current returned report grows with retained detections and quarantine data. That distinction provides a concrete direction for future work toward strict bounded-memory, production-scale analysis.

## References

[1] LogLens project source, “LogLens — Security Log Intelligence,” GitHub repository, 2026. [Online]. Available: https://github.com/VanshikaShrivastava-web/loglens-security-log-analysis

[2] W. Foundation, “Python `tracemalloc` — Trace memory allocations,” Python Documentation. [Online]. Available: https://docs.python.org/3/library/tracemalloc.html

[3] M. Jones, “Common Log Format,” W3C Extended Log File Format Working Draft, 1996. [Online]. Available: https://www.w3.org/TR/WD-logfile.html
