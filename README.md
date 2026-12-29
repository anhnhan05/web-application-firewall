Web Application Firewall (WAF)
A configurable Python reverse-proxy firewall that inspects HTTP requests before forwarding them to a backend application. Developed as a cybersecurity engineering portfolio project and evaluated in a controlled local lab against a Django social networking application built for CMPUT 404 at the University of Alberta.

Status: functional educational prototype, not a production-ready firewall.
Project highlights
- Seven configurable signature rules for selected SQL injection, cross-site scripting, command injection, path traversal, and sensitive-file access patterns.
- Inspection of URL paths, query parameters, nested JSON, URL-encoded forms, and plain-text request bodies.
- Redis-backed rate limiting with atomic counters and temporary IP blocking, including a separate login-request threshold.
- Asynchronous reverse proxy built with FastAPI, Uvicorn, and HTTPX.
- Structured, rotating JSON Lines security logs.
- Offline detection tests, Redis behavior tests, and automated end-to-end HTTP security regression tests.
- Evaluated against an existing Django application with its native security controls left enabled.
Security evaluation
Total HTTP test cases	19
Malicious signature cases	10
True positives	10
False negatives	0
Legitimate input cases	7
True negatives	5
False positives	2
Signature detection rate	100.00% (10/10)
False-positive rate	28.57% (2/7)
Exceptional-condition tests	2/2 passed
Inconclusive cases	0
Detection breakdown
Attack-signature category	Tested	Blocked by WAF
SQL injection	3	3
Cross-site scripting	3	3
Command injection	1	1
Path traversal	1	1
Sensitive file access	2	2
Total	10	10
Both additional exceptional-condition checks passed: malformed JSON returned HTTP 400 and unsupported content encoding returned HTTP 415.

False-positive analysis: Two legitimate SQL and HTML tutorial inputs were blocked by signature rules. These inputs were deliberately included to evaluate false positives. Five of seven legitimate input cases produced the same HTTP status through the WAF as against Django directly. This exposes the need for context-aware rule tuning before deployment.

Detection rate = TP / (TP + FN); false-positive rate = FP / (FP + TN). Exceptional-condition checks are excluded from these calculations.

These percentages describe this small, curated test set only. They are not evidence of comprehensive attack prevention, successful exploitation of the backend, or complete OWASP Top 10 coverage. Performance benchmarking has not yet been completed.
Architecture
```mermaid
flowchart LR
    C["Browser / local test client"] -->|"HTTP :8081"| W["FastAPI WAF"]
    W <-->|"Counters and cooldowns :6380"| R[("Redis")]
    W --> I["Request inspection and rule engine"]
    I -->|"Allowed requests"| B["Django backend :8000"]
    I -->|"Blocked requests"| E["HTTP 403 / other rejection"]
    W -->|"Rate limit exceeded"| Q["HTTP 429"]
    W --> L[("Rotating JSONL security logs")]
```
The WAF acts as an additional defensive layer; it does not replace Django's authentication, authorization or CSRF protection.
Service	Local address
WAF	http://127.0.0.1:8081
Django backend	http://127.0.0.1:8000
Redis	127.0.0.1:6380
Technology stack
Technology	Purpose
Python	Core implementation and automation
FastAPI and Uvicorn	HTTP server and middleware
HTTPX	Asynchronous backend forwarding and HTTP tests
Redis	Shared counters, expiration and temporary blocks
Lua	Atomic counter and block updates
Regex and JSON	Configurable security rules
Pytest	Offline regression tests
Docker	Local Redis container
JSON Lines and Python logging	Structured security event recording
Security implementation
Rule engine
Rules are stored in rules/security_rules.json with unique identifiers, OWASP mappings, descriptions, enabled flags, scopes, and patterns. The detector validates and compiles the rules at startup.
Rule ID	Signature family
SQLI_001	UNION SELECT
SQLI_002	Simple boolean equality
XSS_001	Script elements
XSS_002	Selected inline HTML event handlers
CMDI_001	Selected shell-command patterns
TRAVERSAL_001	Parent directory traversal
SENSITIVE_001	Requests to selected sensitive URL paths
Example rule:
{
  "id": "SQLI_001",
  "owasp": "A05:2025",
  "description": "UNION SELECT signature",
  "scope": "all",
  "enabled": true,
  "pattern": "\\bunion\\s+(?:all\\s+)?select\\b"
}
Redis rate limiting
Scope	Allowance	Counting window	Cooldown
General traffic	120 requests	60 seconds	60 seconds
Login POST requests	5 requests	60 seconds	30 seconds
Counters are scoped by client IP and request category. Redis expiration removes counters and temporary block keys automatically. A Lua script performs the read, increment, expiration, and block operations atomically. Requests exceeding their allowance receive HTTP 429 with a Retry-After header. If Redis is unavailable, the WAF returns HTTP 503 instead of silently bypassing rate limiting.
Security logging
Structured events are written to logs/security.jsonl. Each record contains a UTC timestamp, request ID, source IP, HTTP method, coarse route group, decision, rule identifier where applicable, response status and processing latency.

Logging avoids raw request bodies, query values, passwords, cookies and authorization headers. Files rotate at 5 MiB with up to three backups. Responses rejected by Django are distinguished from requests blocked by the WAF.
OWASP Top 10:2025 alignment
Risk category	Coverage
A01 — Broken Access Control	Partial: traversal signatures; application-specific authorization and SSRF require separate controls.
A02 — Security Misconfiguration	Partial: selected sensitive path requests.
A03 — Software Supply Chain Failures	Not evaluated; dependency and build-process auditing remain separate.
A04 — Cryptographic Failures	Not evaluated; the local lab uses HTTP.
A05 — Injection	Selected SQLi, XSS and command-injection signatures tested.
A06 — Insecure Design	Requires application threat modeling and business-logic review.
A07 — Authentication Failures	Partial: login rate limiting; Django owns authentication.
A08 — Software or Data Integrity Failures	Not evaluated; integrity and trust boundaries require separate controls.
A09 — Security Logging and Alerting Failures	Structured event logging implemented; no production alerting pipeline.
A10 — Mishandling of Exceptional Conditions	Partial: malformed JSON and unsupported encoding tested; a body-size limit is configured.
OWASP Top 10 is a risk framework, not a certification or a claim that a WAF can protect against every category.
