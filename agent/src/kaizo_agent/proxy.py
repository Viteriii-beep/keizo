"""Proxy inverso protegido: pone a Keizo delante de CUALQUIER app (PHP, Node, Ruby, Java...).

    visitante → kaizo-agent proxy (:8080) → tu app (:3000)

Requiere los extras: pip install "kaizo-agent[proxy]"
"""

from __future__ import annotations

from typing import Any

import httpx

from .config import AgentConfig
from .engine import Kaizo
from .middleware.asgi import KaizoMiddleware, Message, Receive, Scope, Send

HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


class ReverseProxy:
    """App ASGI que reenvía cada petición a la app protegida, en streaming."""

    def __init__(self, upstream: str, *, client: httpx.AsyncClient | None = None, timeout: float = 60.0) -> None:
        self.upstream = upstream.rstrip("/")
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(timeout, connect=10.0),
            follow_redirects=False,
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=50),
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope["type"] != "http":  # WebSockets aún no están soportados en modo proxy
            await send({"type": "websocket.close", "code": 1003})
            return

        raw_path = scope.get("raw_path") or scope["path"].encode("utf-8")
        query = scope.get("query_string", b"")
        url = self.upstream + raw_path.decode("latin-1") + (f"?{query.decode('latin-1')}" if query else "")

        headers: list[tuple[bytes, bytes]] = []
        host = b""
        forwarded_for = b""
        for name, value in scope.get("headers", ()):
            lower = name.lower()
            if lower == b"host":
                host = value
            elif lower == b"x-forwarded-for":
                forwarded_for = value
            elif lower.decode("latin-1") not in HOP_BY_HOP:
                headers.append((name, value))
        client = scope.get("client")
        peer = client[0].encode("latin-1") if client else b""
        headers.append((b"x-forwarded-for", b", ".join(p for p in (forwarded_for, peer) if p)))
        headers.append((b"x-forwarded-proto", scope.get("scheme", "http").encode("latin-1")))
        if host:
            headers.append((b"x-forwarded-host", host))

        method = scope.get("method", "GET")
        content = _stream_body(receive) if method not in ("GET", "HEAD", "OPTIONS") else None
        request = self._client.build_request(method, url, headers=headers, content=content)
        try:
            response = await self._client.send(request, stream=True)
        except httpx.HTTPError:
            await _plain(send, 502, b"La app protegida no responde (502).")
            return
        try:
            response_headers = [
                (name, value) for name, value in response.headers.raw if name.decode("latin-1").lower() not in HOP_BY_HOP
            ]
            await send({"type": "http.response.start", "status": response.status_code, "headers": response_headers})
            if response.is_stream_consumed:  # el transporte ya entregó el cuerpo completo
                await send({"type": "http.response.body", "body": response.content, "more_body": False})
                return
            async for chunk in response.aiter_raw():
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            await response.aclose()

    async def _lifespan(self, receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await self._client.aclose()
                await send({"type": "lifespan.shutdown.complete"})
                return


async def _stream_body(receive: Receive) -> Any:
    while True:
        message: Message = await receive()
        if message["type"] != "http.request":
            return
        chunk = message.get("body", b"")
        if chunk:
            yield chunk
        if not message.get("more_body", False):
            return


async def _plain(send: Send, status: int, body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


def build_proxy_app(
    upstream: str, config: AgentConfig | None = None, *, client: httpx.AsyncClient | None = None
) -> KaizoMiddleware:
    agent = Kaizo(config or AgentConfig.from_env())
    return KaizoMiddleware(ReverseProxy(upstream, client=client), agent=agent)
