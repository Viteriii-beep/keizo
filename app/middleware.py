"""Middleware HTTP: protección CSRF, cookie de visitante y cabeceras de seguridad."""

from __future__ import annotations

import logging
import secrets
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from fastapi import Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse

from .config import settings
from .web import VISITOR_COOKIE, VISITOR_RE

logger = logging.getLogger("kaizo.security")

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
MAX_API_BODY = 1_000_000

# Páginas con datos sensibles: nunca se guardan en la caché del navegador (clave en equipos compartidos).
NO_STORE_PREFIXES = ("/panel", "/admin", "/cuenta", "/api/")

# Los formularios solo pueden ir a Keizo y, tras "Activar Pro", a las páginas de pago (el navegador
# también aplica form-action a la redirección hacia la pasarela).
PAYMENT_PAGES = "https://www.paypal.com https://www.sandbox.paypal.com https://app.recurrente.com"
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; media-src 'self'; frame-src 'none'; "
    "worker-src 'self'; manifest-src 'self'; "
    f"object-src 'none'; base-uri 'self'; form-action 'self' {PAYMENT_PAGES}; "
    "frame-ancestors 'none'; upgrade-insecure-requests"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=(), accelerometer=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Permitted-Cross-Domain-Policies": "none",
}


def _expected_host(request: Request) -> str:
    if settings.trust_proxy and request.headers.get("x-forwarded-host"):
        return request.headers["x-forwarded-host"]
    return request.headers.get("host", "")


async def security_middleware(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    path = request.url.path
    is_api = path.startswith("/api/")

    if request.method in UNSAFE_METHODS:
        if is_api:
            length = request.headers.get("content-length")
            if length and length.isdigit() and int(length) > MAX_API_BODY:
                logger.warning("Petición API rechazada por tamaño (%s bytes) en %s", length, path)
                return JSONResponse({"detail": "Cuerpo demasiado grande"}, status_code=413)
        else:
            # CSRF: un formulario de otro sitio no puede actuar en nombre del usuario.
            origin = request.headers.get("origin") or request.headers.get("referer")
            if origin and urlsplit(origin).netloc != _expected_host(request):
                logger.warning("CSRF bloqueado: %s intentó %s %s", urlsplit(origin).netloc, request.method, path)
                return PlainTextResponse("Solicitud de otro sitio bloqueada.", status_code=403)

    visitor = request.cookies.get(VISITOR_COOKIE, "")
    is_new = not VISITOR_RE.match(visitor)
    if is_new:
        visitor = secrets.token_urlsafe(18)
    request.state.visitor_id = visitor

    response = await call_next(request)

    for header, value in SECURITY_HEADERS.items():
        response.headers.setdefault(header, value)
    if settings.secure_cookies:
        response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
    if any(path.startswith(prefix) for prefix in NO_STORE_PREFIXES):
        response.headers["Cache-Control"] = "no-store"
    if is_new and not is_api:
        response.set_cookie(
            VISITOR_COOKIE,
            visitor,
            max_age=365 * 24 * 3600,
            httponly=True,
            samesite="lax",
            secure=settings.secure_cookies,
        )
    return response
