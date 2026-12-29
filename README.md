Web Application Firewall (WAF)
A configurable Python reverse-proxy firewall that inspects HTTP requests before forwarding them to a backend application.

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

> The WAF acts as an additional defensive layer rather than a replacement for Django's authentication, authorization, and CSRF protection.

## Local Environment

| Service | Local Address |
|---|---|
| WAF | `http://127.0.0.1:8081` |
| Django Backend | `http://127.0.0.1:8000` |
| Redis | `127.0.0.1:6380` |

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core implementation and automation |
| FastAPI & Uvicorn | HTTP server and middleware |
| HTTPX | Asynchronous request forwarding and HTTP testing |
| Redis | Request counters, expiration, and temporary IP blocking |
| Lua | Atomic rate-limiting operations |
| Regex & JSON | Configurable attack detection rules |
| Pytest | Automated regression testing |
| Docker | Containerized Redis environment |
| JSON Lines & Python Logging | Structured security event logging |

---

## Security Implementation

### 1. Configurable Rule Engine

Security rules are stored in `rules/security_rules.json`.

Each rule contains:

- Unique rule identifier
- OWASP risk category
- Rule description
- Enabled or disabled status
- Inspection scope
- Regular expression pattern

Rules are validated and compiled during application startup.

#### Implemented Security Rules

| Rule ID | Detection Signature |
|---|---|
| `SQLI_001` | UNION SELECT injection patterns |
| `SQLI_002` | Boolean equality patterns |
| `XSS_001` | Script elements |
| `XSS_002` | Selected inline HTML event handlers |
| `CMDI_001` | Selected shell-command patterns |
| `TRAVERSAL_001` | Parent directory traversal |
| `SENSITIVE_001` | Requests to selected sensitive URL paths |

#### Example Rule Configuration

```json
{
    "id": "SQLI_001",
    "owasp": "A05:2025",
    "description": "UNION SELECT signature",
    "scope": "all",
    "enabled": true,
    "pattern": "\\bunion\\s+(?:all\\s+)?select\\b"
}
```

### 2. Redis-Backed Rate Limiting

The WAF implements request rate limiting and temporary IP blocking using Redis.

| Request Scope | Maximum Requests | Time Window | Cooldown |
|---|---:|---:|---:|
| General traffic | 120 | 60 seconds | 60 seconds |
| Login POST requests | 5 | 60 seconds | 30 seconds |

**Implementation features:**

- Request counters scoped by client IP and request category.
- Automatic counter expiration and temporary block removal.
- Atomic counter updates using Lua scripts.
- HTTP `429 Too Many Requests` with a `Retry-After` header when limits are exceeded.
- HTTP `503 Service Unavailable` when Redis is unavailable, preventing silent bypass of rate limiting.

### 3. Structured Security Logging

Security events are recorded in `logs/security.jsonl`.

Each event contains:

- UTC timestamp
- Unique request identifier
- Source IP address
- HTTP method
- Route group
- Security decision
- Matched security rule
- HTTP response status
- Processing latency

**Logging features:**

- JSON Lines format for structured event analysis.
- Automatic log rotation at 5 MiB with up to three backup files.
- Separation of WAF-generated rejections from backend-generated rejections.
- Exclusion of raw request bodies, query values, passwords, cookies, and authorization headers.

---

## OWASP Top 10:2025 Alignment

The following table summarizes the WAF's implemented controls and remaining limitations.

| ID | Risk Category | Coverage |
|---|---|---|
| A01 | Broken Access Control | Partial — selected path traversal signatures |
| A02 | Security Misconfiguration | Partial — selected sensitive file access rules |
| A03 | Software Supply Chain Failures | Not evaluated — requires dependency and supply-chain auditing |
| A04 | Cryptographic Failures | Not evaluated — local environment uses HTTP |
| A05 | Injection | Selected SQL injection, XSS, and command injection signatures tested |
| A06 | Insecure Design | Requires application-specific threat modeling and business logic review |
| A07 | Authentication Failures | Partial — login rate limiting and temporary blocking |
| A08 | Software or Data Integrity Failures | Not evaluated — requires separate integrity controls |
| A09 | Security Logging and Alerting Failures | Structured security logging implemented |
| A10 | Mishandling of Exceptional Conditions | Partial — malformed JSON, unsupported encoding, and configured request body size limits |

> **Important:** This project uses OWASP Top 10:2025 as a security risk framework. It is not an OWASP-certified solution and does not claim comprehensive protection against all ten risk categories.
