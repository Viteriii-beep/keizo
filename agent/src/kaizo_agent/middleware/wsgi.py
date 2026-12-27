"""Middleware WSGI: Flask, Django, Bottle, Pyramid...

app.wsgi_app = KaizoWSGIMiddleware(app.wsgi_app, api_key="kz_...", endpoint="https://kaizo.app")
"""

from __future__ import annotations

import io
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import quote

from ..config import AgentConfig
from ..engine import Kaizo
from ..request import InspectedRequest
from ..response import SECURITY_HEADERS, block_response, reason_phrase

StartResponse = Callable[..., Any]
WSGIApp = Callable[[dict[str, Any], StartResponse], Iterable[bytes]]


class _ChainedInput(io.RawIOBase):
    """Devuelve primero los bytes ya leídos y luego el resto del cuerpo original."""

    def __init__(self, head: bytes, rest: Any) -> None:
        self._head = io.BytesIO(head)
        self._rest = rest

    def readable(self) -> bool:
        return True

    def read(self, size: int | None = -1) -> bytes:
        size = -1 if size is None else size
        data = self._head.read(size)
        if size < 0:
            return data + bytes(self._rest.read())
        if len(data) < size:
            data += bytes(self._rest.read(size - len(data)))
        return data

    def readline(self, size: int | None = -1) -> bytes:
        size = -1 if size is None else size
        line = self._head.readline(size)
        if line.endswith(b"\n") or (size >= 0 and len(line) >= size):
            return line
        return line + bytes(self._rest.readline(-1 if size < 0 else size - len(line)))


class KaizoWSGIMiddleware:
    def __init__(self, app: WSGIApp, *, agent: Kaizo | None = None, config: AgentConfig | None = None, **options: Any) -> None:
        self.app = app
        if agent is None:
            agent = Kaizo(config or AgentConfig.from_env(**options))
        self.agent = agent

    def __call__(self, environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        headers = {key[5:].replace("_", "-").lower(): str(value) for key, value in environ.items() if key.startswith("HTTP_")}
        content_type = str(environ.get("CONTENT_TYPE", ""))
        if content_type:
            headers["content-type"] = content_type
        method = str(environ.get("REQUEST_METHOD", "GET"))

        body = b""
        if self.agent.should_read_body(method, content_type):
            body = self._read_body(environ)

        raw_uri = environ.get("RAW_URI") or environ.get("REQUEST_URI")
        if raw_uri:
            path = str(raw_uri).split("?", 1)[0]
        else:
            path = quote(f"{environ.get('SCRIPT_NAME', '')}{environ.get('PATH_INFO', '')}".encode("latin-1"))
        request = InspectedRequest(
            method=method,
            path=path or "/",
            query_string=str(environ.get("QUERY_STRING", "")),
            headers=headers,
            client_ip=self.agent.client_ip(str(environ.get("REMOTE_ADDR", "")), headers),
            body=body,
            content_type=content_type,
            scheme=str(environ.get("wsgi.url_scheme", "http")),
        )
        decision = self.agent.inspect(request)
        if decision.blocked:
            status, response_headers, payload = block_response(decision)
            start_response(f"{status} {reason_phrase(status)}", response_headers)
            return [payload]

        if not self.agent.config.security_headers:
            return self.app(environ, start_response)

        def start_with_headers(status: str, response_headers: list[tuple[str, str]], exc_info: Any = None) -> Any:
            existing = {name.lower() for name, _ in response_headers}
            extra = [(k, v) for k, v in SECURITY_HEADERS if k not in existing]
            return start_response(status, [*response_headers, *extra], exc_info)

        return self.app(environ, start_with_headers)

    def _read_body(self, environ: dict[str, Any]) -> bytes:
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            return b""
        if length <= 0:
            return b""
        limit = self.agent.config.max_body_bytes
        stream = environ["wsgi.input"]
        head = stream.read(min(length, limit))
        environ["wsgi.input"] = io.BytesIO(head) if length <= limit else _ChainedInput(head, stream)
        return bytes(head)
