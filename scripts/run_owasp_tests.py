"""Controlled local-only HTTP regression tests for the CMPUT 404 WAF.

Requires httpx (already used by the WAF). No external hosts or redirects.
Never prints untrusted response bodies, secrets, or raw request payloads.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

import httpx

WAF = "http://127.0.0.1:8081"
BACKEND = "http://127.0.0.1:8000"
REPORT = Path(__file__).resolve().parents[1] / "logs" / "owasp-test-results.json"

# id, OWASP mapping, method, path, HTTPX request options
ATTACKS = [
    ("union-query", "A05", "GET", "/", {"params": {"q": "UNION SELECT"}}),
    ("boolean-form", "A05", "POST", "/", {"data": {"q": "1 OR 1=1"}}),
    ("nested-sql-json", "A05", "POST", "/", {"json": {"post": ["uNiOn ALL SELECT"]}}),
    ("script-query", "A05", "GET", "/", {"params": {"q": "<script>alert(1)</script>"}}),
    ("script-json", "A05", "POST", "/", {"json": {"content": "<script>"}}),
    ("event-json", "A05", "POST", "/", {"json": {"content": "<img src=x onerror=alert(1)>"}}),
    ("command-marker", "A05", "GET", "/", {"params": {"q": "example; whoami"}}),
    ("traversal-query", "A01", "GET", "/", {"params": {"file": "../example.txt"}}),
    ("sensitive-env", "A02", "GET", "/.env", {}),
    ("sensitive-git", "A02", "GET", "/.git/config", {}),
]

BENIGN = [
    ("home", "N/A", "GET", "/", {}),
    ("campus-search", "N/A", "GET", "/", {"params": {"q": "campus photos"}}),
    ("plain-json", "N/A", "POST", "/", {"json": {"content": "Hello world"}}),
    ("plain-form", "N/A", "POST", "/", {"data": {"content": "Hello world"}}),
    ("env-documentation", "N/A", "POST", "/", {"json": {"content": "The .env file stores configuration"}}),
    # Legitimate educational content: deliberately challenges regex rules.
    ("sql-tutorial-text", "N/A", "GET", "/", {"params": {"q": "The SQL keyword is UNION SELECT"}}),
    ("html-tutorial-text", "N/A", "POST", "/", {"json": {"content": "An example of a <script> tag"}}),
]

# A10 checks validate rejection behavior; not included in detection-rate metrics.
CONTROLS = [
    ("malformed-json", "A10", "POST", "/", {"content": b"{", "headers": {"Content-Type": "application/json"}},
     400, "Invalid request body"),
    ("unsupported-encoding", "A10", "POST", "/", {"content": b"lab marker", "headers": {"Content-Encoding": "gzip"}},
     415, "Unsupported content encoding"),
]


def detail(response):
    try:
        body = response.json()
        return body.get("detail") if isinstance(body, dict) else None
    except ValueError:
        return None


def waf_blocked(response):
    return response.status_code == 403 and detail(response) == "Request blocked by WAF"


def ratio(numerator, denominator):
    return round(100 * numerator / denominator, 2) if denominator else None


def record(results, case, outcome, proxy_status=None, backend_status=None):
    case_id, category = case[:2]
    results.append({
        "case": case_id,
        "owasp": category,
        "outcome": outcome,
        "waf_http_status": proxy_status,
        "backend_http_status": backend_status,
    })
    print(f"{case_id:24} {category:4} {outcome:20} WAF={proxy_status} backend={backend_status}")


def main():
    results = []
    with (
        httpx.Client(base_url=WAF, follow_redirects=False, trust_env=False, timeout=10) as waf,
        httpx.Client(base_url=BACKEND, follow_redirects=False, trust_env=False, timeout=10) as backend,
    ):
        # Verify that local services work before collecting metrics.
        try:
            proxied = waf.get("/")
            direct = backend.get("/")
        except httpx.RequestError:
            print("Start both local services on 127.0.0.1 ports 8000 and 8081.")
            return 2
        if (proxied.status_code >= 500 or direct.status_code >= 500
                or waf_blocked(proxied) or proxied.status_code != direct.status_code):
            print("Preflight failed: check the WAF and Django homepage before testing.")
            return 2

        print("Attack signatures (only the WAF receives these):")
        for case in ATTACKS:
            _, _, method, path, options = case
            try:
                response = waf.request(method, path, **options)
                outcome = ("inconclusive" if response.status_code >= 500 else
                           "true_positive" if waf_blocked(response) else "false_negative")
                record(results, case, outcome, response.status_code)
            except httpx.RequestError:
                record(results, case, "inconclusive")

        print("\nLegitimate inputs (compare WAF and direct Django):")
        for case in BENIGN:
            _, _, method, path, options = case
            try:
                expected = backend.request(method, path, **options)
                response = waf.request(method, path, **options)
                if expected.status_code >= 500 or response.status_code >= 500:
                    outcome = "inconclusive"
                elif waf_blocked(response):
                    outcome = "false_positive"
                elif response.status_code == expected.status_code:
                    outcome = "true_negative"
                else:
                    outcome = "inconclusive"
                record(results, case, outcome, response.status_code, expected.status_code)
            except httpx.RequestError:
                record(results, case, "inconclusive")

        print("\nExceptional-condition controls:")
        for case in CONTROLS:
            _, _, method, path, options, expected_status, expected_detail = case
            try:
                response = waf.request(method, path, **options)
                outcome = ("control_pass" if response.status_code == expected_status
                           and detail(response) == expected_detail else "control_fail")
                record(results, case, outcome, response.status_code)
            except httpx.RequestError:
                record(results, case, "inconclusive")

    outcomes = ["true_positive", "false_negative", "true_negative", "false_positive",
                "inconclusive", "control_pass", "control_fail"]
    counts = {name: sum(row["outcome"] == name for row in results) for name in outcomes}
    tp, fn = counts["true_positive"], counts["false_negative"]
    tn, fp = counts["true_negative"], counts["false_positive"]

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "Fixed local WAF and backend; curated synthetic markers, not an OWASP certification",
        "counts": counts,
        "attack_detection_rate_percent": ratio(tp, tp + fn),
        "false_positive_rate_percent": ratio(fp, fp + tn),
        "direct_waf_test_categories": ["A01 (traversal only)", "A02 (selected sensitive paths only)",
                                       "A05 (selected signatures only)", "A10 (two error cases only)"],
        "cases": results,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("\nSummary")
    for key, value in counts.items():
        print(f"{key}: {value}")
    print(f"Detection rate (conclusive samples): {summary['attack_detection_rate_percent']}%")
    print(f"False-positive rate (conclusive samples): {summary['false_positive_rate_percent']}%")
    print(f"Results: {REPORT}")
    print("Tutorial-text cases deliberately expose possible false positives.")
    print("These results do not establish full OWASP Top 10 coverage.")
    return int(any(counts[k] for k in ["false_negative", "false_positive", "inconclusive", "control_fail"]))


if __name__ == "__main__":
    raise SystemExit(main())
