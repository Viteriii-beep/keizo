"""Middleware ASGI: FastAPI, Starlette, Django (asgi), Quart, Litestar...

app.add_middleware(KaizoMiddleware, api_key="kz_...", endpoint="https://kaizo.app")
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any
from urllib.parse import quote

from ..config import AgentConfig
from ..engine import Kaizo
from ..request import InspectedRequest
from ..response import SECURITY_HEADERS, block_response

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class KaizoMiddleware:
    def __init__(self, app: ASGIApp, *, agent: Kaizo | None = None, config: AgentConfig | None = None, **options: Any) -> None:
        self.app = app
        if agent is None:
            agent = Kaizo(config or AgentConfig.from_env(**options))
        self.agent = agent

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = _headers(scope)
        method = scope.get("method", "GET")
        content_type = headers.get("content-type", "")
        body = b""
        replay: list[Message] = []
        if self.agent.should_read_body(method, content_type):
            body, replay = await _buffer_body(receive, self.agent.config.max_body_bytes)

        raw_path = scope.get("raw_path")
        path = raw_path.decode("latin-1") if raw_path else quote(scope.get("path", "/"))
        client = scope.get("client")
        request = InspectedRequest(
            method=method,
            path=path,
            query_string=scope.get("query_string", b"").decode("latin-1"),
            headers=headers,
            client_ip=self.agent.client_ip(client[0] if client else "", headers),
            body=body,
            content_type=content_type,
            scheme=scope.get("scheme", "http"),
        )
        decision = self.agent.inspect(request)
        if decision.blocked:
            status, response_headers, payload = block_response(decision)
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [(k.encode("latin-1"), v.encode("latin-1")) for k, v in response_headers],
                }
            )
            await send({"type": "http.response.body", "body": payload, "more_body": False})
            return

        downstream_receive = _replaying(replay, receive) if replay else receive
        downstream_send = _with_security_headers(send) if self.agent.config.security_headers else send
        await self.app(scope, downstream_receive, downstream_send)


def _headers(scope: Scope) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw_name, raw_value in scope.get("headers", ()):
        name = raw_name.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        result[name] = f"{result[name]}, {value}" if name in result else value
    return result


async def _buffer_body(receive: Receive, limit: int) -> tuple[bytes, list[Message]]:
    """Lee el cuerpo hasta `limit` bytes y guarda los mensajes para reenviarlos a la app."""
    chunks: list[bytes] = []
    replay: list[Message] = []
    total = 0
    while True:
        message = await receive()
        replay.append(message)
        if message["type"] != "http.request":
            break
        chunk = message.get("body", b"")
        chunks.append(chunk)
        total += len(chunk)
        if not message.get("more_body", False) or total >= limit:
            break
    return b"".join(chunks)[:limit], replay


def _replaying(replay: list[Message], receive: Receive) -> Receive:
    pending = list(replay)

    async def wrapped() -> Message:
        if pending:
            return pending.pop(0)
        return await receive()

    return wrapped


def _with_security_headers(send: Send) -> Send:
    async def wrapped(message: Message) -> None:
        if message["type"] == "http.response.start":
            existing = {name.lower() for name, _ in message.get("headers", ())}
            extra = [(k.encode(), v.encode()) for k, v in SECURITY_HEADERS if k.encode() not in existing]
            if extra:
                message = {**message, "headers": [*message.get("headers", ()), *extra]}
        await send(message)

    return wrapped
