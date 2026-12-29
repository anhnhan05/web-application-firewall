from fastapi import FastAPI, Request, Response, HTTPException
import httpx
from src.detection import inspect_url, inspect_body
from src.rate_limiter import check_rate_limit
from redis.exceptions import RedisError

from time import perf_counter
from uuid import uuid4
from src.security_logger import log_event, get_route_group

app = FastAPI(
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)

@app.middleware("http")
async def security_logging(request: Request, call_next):

    start_time = perf_counter()
    request_id = uuid4().hex

    request.state.backend_responded = False
    request.state.rule_id = None
    request.state.reason = None

    status_code = 500

    try:
        response = await call_next(request)

        status_code = response.status_code
        response.headers["X-Request-ID"] = request_id

        return response

    finally:
        latency = (perf_counter() - start_time) * 1000

        if request.state.backend_responded:
            action = "forwarded"

        elif status_code >= 500:
            action = "error"

        else:
            action = "blocked"

        log_event(
            request_id=request_id,
            source_ip=request.client.host if request.client else None,
            method=request.method,
            route_group=get_route_group(request.url.path),
            action=action,
            rule_id=request.state.rule_id,
            reason=request.state.reason,
            status_code=status_code,
            latency_ms=round(latency, 3)
        )

BACKEND_URL = "http://127.0.0.1:8000"
MAX_BODY_SIZE = 16 * 1024 * 1024

HOP_BY_HOP_HEADERS = {
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
    b"content-length"
}


def filter_headers(headers):
    excluded = HOP_BY_HOP_HEADERS.copy()

    for name, value in headers:
        if name.lower() == b"connection":
            excluded.update(
                item.strip().lower()
                for item in value.split(b",")
            )

    return [
        (name.lower(), value)
        for name, value in headers
        if name.lower() not in excluded
    ]


@app.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE",
             "PATCH", "OPTIONS", "HEAD"]
)


async def reverse_proxy(request: Request, path: str):
    if request.client is None:
        raise HTTPException(
            status_code=400,
            detail="Unknown client address"
        )

    client_ip = request.client.host

    try:
        allowed, retry_after = await check_rate_limit(
            client_ip,
            "general",
            120,
            60,
            60
        )

        if not allowed:
            request.state.reason = "general_rate_limit"
            raise HTTPException(
                status_code=429,
                detail="Too many requests",
                headers={"Retry-After": str(retry_after)}
            )

        if (
            request.method == "POST"
            and request.url.path.rstrip("/") in {
                "/accounts/login",
                "/admin/login"
            }
        ):
            allowed, retry_after = await check_rate_limit(
                client_ip,
                "login",
                5,
                60,
                30
            )

            if not allowed:
                request.state.reason = "login_rate_limit"
                raise HTTPException(
                    status_code=429,
                    detail="Too many login requests",
                    headers={"Retry-After": str(retry_after)}
                )

    except RedisError:
        raise HTTPException(
            status_code=503,
            detail="Rate limiter unavailable"
        )
    detected_rule = inspect_url(
        request.url.path,
        request.query_params.multi_items()
    )

    if detected_rule:
        print(f"[WAF] Blocked request: {detected_rule}")
        request.state.rule_id = detected_rule
        request.state.reason = "url_signature"
        raise HTTPException(
            status_code=403,
            detail="Request blocked by WAF"
        )

    body = bytearray()

    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY_SIZE:
            raise HTTPException(
                status_code=413,
                detail="Request body too large"
            )

        body.extend(chunk)

    body = bytes(body)

    content_encoding = request.headers.get(
        "content-encoding", "identity"
    ).lower()

    if body and content_encoding != "identity":
        raise HTTPException(
            status_code=415,
            detail="Unsupported content encoding"
        )

    content_type = request.headers.get("content-type", "")

    try:
        detected_rule = inspect_body(body, content_type)

    except (ValueError, RecursionError):
        raise HTTPException(
            status_code=400,
            detail="Invalid request body"
        )

    if detected_rule:
        print(f"[WAF] Blocked request body: {detected_rule}")
        request.state.rule_id = detected_rule
        request.state.reason = "body_signature"
        raise HTTPException(
            status_code=403,
            detail="Request blocked by WAF"
        )


    raw_path = request.scope["raw_path"]
    query = request.scope["query_string"]

    if query:
        raw_path += b"?" + query

    target_url = httpx.URL(BACKEND_URL).copy_with(
        raw_path=raw_path
    )

    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            timeout=30.0
        ) as client:

            upstream = await client.request(
                method=request.method,
                url=target_url,
                headers=filter_headers(request.headers.raw),
                content= body
            )

    except httpx.RequestError:
        raise HTTPException(
            status_code=502,
            detail="Backend server unavailable"
        )

    request.state.backend_responded = True
    response = Response(
        content=upstream.content,
        status_code=upstream.status_code
    )

    response.raw_headers.extend(
        (name, value)
        for name, value in filter_headers(upstream.headers.raw)
        if name != b"content-encoding"
    )

    return response