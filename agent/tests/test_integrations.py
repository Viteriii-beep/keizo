"""El agente funcionando dentro de apps reales: ASGI (Starlette), WSGI y proxy."""

from __future__ import annotations

import io
import json
from wsgiref.util import setup_testing_defaults

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from kaizo_agent import AgentConfig, Kaizo, KaizoMiddleware, KaizoWSGIMiddleware
from kaizo_agent.proxy import ReverseProxy, build_proxy_app

UNLIMITED = {"rate_limit_requests": 10**9, "ban_after_blocks": 10**9}


# ----------------------------------------------------------------- ASGI
async def echo(request: Request) -> JSONResponse:
    body = await request.body()
    return JSONResponse({"path": request.url.path, "body": body.decode(), "q": request.query_params.get("q")})


def starlette_app(**options) -> TestClient:
    app = Starlette(routes=[Route("/{path:path}", echo, methods=["GET", "POST"])])
    app.add_middleware(KaizoMiddleware, **{**UNLIMITED, **options})
    return TestClient(app)


def test_asgi_lets_normal_traffic_through_with_security_headers() -> None:
    client = starlette_app()
    response = client.get("/productos", params={"q": "zapatos rojos"})
    assert response.status_code == 200
    assert response.json()["q"] == "zapatos rojos"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "SAMEORIGIN"


def test_asgi_blocks_attack_with_friendly_page() -> None:
    client = starlette_app()
    response = client.get("/buscar", params={"q": "1' OR '1'='1"})
    assert response.status_code == 403
    assert "Acceso bloqueado" in response.text
    assert "Protegido por Keizo" in response.text
    assert len(response.headers["x-kaizo-incident"]) == 16


def test_asgi_inspects_json_body_and_app_still_receives_it() -> None:
    client = starlette_app()
    blocked = client.post("/api/login", json={"user": "admin' OR '1'='1"})
    assert blocked.status_code == 403
    ok = client.post("/api/login", json={"user": "ana@example.com", "note": "hola"})
    assert ok.status_code == 200
    assert json.loads(ok.json()["body"]) == {"user": "ana@example.com", "note": "hola"}


def test_asgi_large_body_passes_through_intact() -> None:
    client = starlette_app(max_body_bytes=1024)
    payload = "a" * 50_000
    response = client.post("/upload", content=payload, headers={"content-type": "text/plain"})
    assert response.status_code == 200
    assert response.json()["body"] == payload


def test_asgi_security_headers_can_be_disabled() -> None:
    client = starlette_app(security_headers=False)
    assert "x-frame-options" not in client.get("/").headers


# ----------------------------------------------------------------- WSGI
def wsgi_app(environ, start_response):
    length = int(environ.get("CONTENT_LENGTH") or 0)
    body = environ["wsgi.input"].read(length) if length else b""
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"OK:" + body]


def call_wsgi(app, path="/", query="", method="GET", body=b"", content_type=""):
    environ: dict = {}
    setup_testing_defaults(environ)
    environ.update(
        {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "REMOTE_ADDR": "203.0.113.20",
            "HTTP_USER_AGENT": "Mozilla/5.0",
            "wsgi.input": io.BytesIO(body),
            "CONTENT_LENGTH": str(len(body)),
        }
    )
    if content_type:
        environ["CONTENT_TYPE"] = content_type
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status
        captured["headers"] = dict(headers)

    output = b"".join(app(environ, start_response))
    return captured["status"], captured["headers"], output


def test_wsgi_blocks_attacks_and_passes_normal_requests() -> None:
    app = KaizoWSGIMiddleware(wsgi_app, **UNLIMITED)
    status, headers, _ = call_wsgi(app, path="/buscar", query="q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert status.startswith("403")
    status, headers, body = call_wsgi(app, path="/buscar", query="q=zapatos")
    assert status.startswith("200") and body == b"OK:"
    assert headers["x-content-type-options"] == "nosniff"


def test_wsgi_form_body_is_inspected_and_preserved() -> None:
    app = KaizoWSGIMiddleware(wsgi_app, **UNLIMITED)
    form = "application/x-www-form-urlencoded"
    status, _, _ = call_wsgi(app, path="/login", method="POST", body=b"user=admin%27--&pass=x", content_type=form)
    assert status.startswith("403")
    status, _, body = call_wsgi(app, path="/login", method="POST", body=b"user=ana&pass=Secreta1", content_type=form)
    assert status.startswith("200") and body == b"OK:user=ana&pass=Secreta1"


def test_wsgi_body_larger_than_limit_is_fully_delivered() -> None:
    app = KaizoWSGIMiddleware(wsgi_app, max_body_bytes=100, **UNLIMITED)
    payload = b"x" * 5000
    status, _, body = call_wsgi(app, path="/upload", method="POST", body=payload, content_type="text/plain")
    assert status.startswith("200") and body == b"OK:" + payload


# ----------------------------------------------------------------- Proxy
class Upstream:
    """App protegida de prueba que cuenta cuántas peticiones le llegan."""

    def __init__(self) -> None:
        self.hits: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.hits.append(request)
        body = f"upstream:{request.url.path}".encode()
        # Respuesta en streaming, como la de un servidor real.
        return httpx.Response(200, headers={"x-upstream": "yes"}, stream=httpx.ByteStream(body))


@pytest.fixture
def proxy_setup():
    upstream = Upstream()
    client = httpx.AsyncClient(transport=httpx.MockTransport(upstream.handler))
    app = build_proxy_app("http://app.internal", AgentConfig(**UNLIMITED), client=client)
    return upstream, app


def test_proxy_forwards_legitimate_requests(proxy_setup) -> None:
    upstream, app = proxy_setup
    with TestClient(app) as client:
        response = client.get("/tienda", params={"q": "café"})
    assert response.status_code == 200
    assert response.text == "upstream:/tienda"
    assert response.headers["x-upstream"] == "yes"
    sent = upstream.hits[0]
    assert sent.headers["x-forwarded-proto"] == "http"
    assert "x-forwarded-for" in sent.headers


def test_proxy_blocks_attack_before_it_reaches_the_app(proxy_setup) -> None:
    upstream, app = proxy_setup
    with TestClient(app) as client:
        response = client.get("/.env")
    assert response.status_code == 403
    assert upstream.hits == []


def test_proxy_forwards_post_body(proxy_setup) -> None:
    upstream, app = proxy_setup
    with TestClient(app) as client:
        response = client.post("/api/orders", json={"sku": "ZR-40"})
    assert response.status_code == 200
    assert json.loads(upstream.hits[0].content) == {"sku": "ZR-40"}


def test_proxy_returns_502_when_app_is_down() -> None:
    def down(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    client = httpx.AsyncClient(transport=httpx.MockTransport(down))
    app = KaizoMiddleware(ReverseProxy("http://app.internal", client=client), agent=Kaizo(AgentConfig(**UNLIMITED)))
    with TestClient(app) as test_client:
        assert test_client.get("/").status_code == 502


def test_plain_text_responses_keep_working() -> None:
    async def hello(_request: Request) -> PlainTextResponse:
        return PlainTextResponse("hola")

    app = Starlette(routes=[Route("/", hello)])
    app.add_middleware(KaizoMiddleware)
    assert TestClient(app).get("/").text == "hola"
