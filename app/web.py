"""Utilidades web compartidas: plantillas, cookies, límites de uso y detección de robots."""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from . import __version__
from .config import settings
from .labels import ATTACK_CATEGORIES, SEVERITY_LABELS
from .scanner.findings import SEVERITIES
from .services.monitor import ago
from .services.plans import plan_state

BASE_DIR = Path(__file__).resolve().parent

VISITOR_COOKIE = "kz_vid"
SESSION_COOKIE = "kz_session"
STAFF_COOKIE = "kz_staff"  # marca tus propias visitas para que no cuenten en las métricas
VISITOR_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")

# Clientes automáticos: nunca cuentan como personas en las métricas.
BOT_USER_AGENT = re.compile(
    r"bot|crawl|spider|slurp|curl|wget|python|httpx|aiohttp|go-http|java/|okhttp|libwww|headless|phantom"
    r"|selenium|puppeteer|playwright|lighthouse|pingdom|uptime|monitor|preview|facebookexternalhit|whatsapp"
    r"|telegram|discord|slack|scanner|kaizo|testclient",
    re.IGNORECASE,
)

# Íconos de línea (24×24), trazo fino y redondeado, diseñados para Keizo.
# Son constantes internas: nunca contienen datos del usuario.
ICONS: dict[str, str] = {
    "shield": '<path d="M12 2.75 19.25 5.5v6.05c0 4.55-3.06 7.93-7.25 9.7-4.19-1.77-7.25-5.15-7.25-9.7V5.5Z"/>',
    # Marca de Keizo en el estilo de los íconos (escudo + K, trazo fino).
    "kaizo": '<path d="M12 2.75 19.25 5.5v6.05c0 4.55-3.06 7.93-7.25 9.7-4.19-1.77-7.25-5.15-7.25-9.7V5.5Z"/><path d="M9.85 8.4v7.2M14.3 8.4l-3.35 3.3 3.45 3.9"/>',
    "shield-check": '<path d="M12 2.75 19.25 5.5v6.05c0 4.55-3.06 7.93-7.25 9.7-4.19-1.77-7.25-5.15-7.25-9.7V5.5Z"/><path d="m8.75 12.1 2.25 2.25 4.25-4.6"/>',
    "lock": '<rect x="5.25" y="10.25" width="13.5" height="10" rx="2.75"/><path d="M8.25 10.25V7.5a3.75 3.75 0 0 1 7.5 0v2.75"/><path d="M12 14.25v2.25"/>',
    "key": '<circle cx="8.25" cy="15.75" r="3.75"/><path d="m11 13 8.25-8.25"/><path d="m16.5 7.5 2 2"/><path d="m14.25 9.75 1.75 1.75"/>',
    "search": '<circle cx="10.75" cy="10.75" r="6.25"/><path d="m20 20-4.75-4.75"/>',
    "alert": '<path d="M10.3 4.3 2.9 17.1A2 2 0 0 0 4.6 20h14.8a2 2 0 0 0 1.7-2.9L13.7 4.3a2 2 0 0 0-3.4 0Z"/><path d="M12 9.5v4"/><path d="M12 16.75h.01"/>',
    "check": '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    "x": '<path d="M6.5 6.5 17.5 17.5M17.5 6.5 6.5 17.5"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.6 3.75 5.6 3.75 9S14.5 18.4 12 21c-2.5-2.6-3.75-5.6-3.75-9S9.5 5.6 12 3Z"/>',
    "bolt": '<path d="M13.25 2.75 5.5 13.25h6l-.75 8 7.75-10.5h-6Z"/>',
    "chart": '<path d="M4.75 19.25h14.5"/><path d="M7.75 16.25v-4.5"/><path d="M12 16.25V7.75"/><path d="M16.25 16.25v-7"/>',
    "user": '<circle cx="12" cy="8.25" r="3.75"/><path d="M5.25 19.75c.9-3.3 3.6-5 6.75-5s5.85 1.7 6.75 5"/>',
    "plus": '<path d="M12 5.25v13.5M5.25 12h13.5"/>',
    "copy": '<rect x="8.75" y="8.75" width="11" height="11" rx="2.5"/><path d="M15.25 8.75V6.25a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2.5"/>',
    "server": '<rect x="3.75" y="4.25" width="16.5" height="6.5" rx="2"/><rect x="3.75" y="13.25" width="16.5" height="6.5" rx="2"/><path d="M7.5 7.5h.01M7.5 16.5h.01"/>',
    "eye": '<path d="M2.75 12S6 5.75 12 5.75 21.25 12 21.25 12 18 18.25 12 18.25 2.75 12 2.75 12Z"/><circle cx="12" cy="12" r="3"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 1.75"/>',
    "chevron": '<path d="m9.5 6 6 6-6 6"/>',
    "terminal": '<rect x="3" y="4.25" width="18" height="15.5" rx="3"/><path d="m7.5 9.5 2.75 2.5-2.75 2.5M13 15h3.5"/>',
    "code": '<path d="m8.5 8-4 4 4 4M15.5 8l4 4-4 4M13.25 5.5l-2.5 13"/>',
    "logout": '<path d="M14.75 4.75h2.5a2 2 0 0 1 2 2v10.5a2 2 0 0 1-2 2h-2.5M10.25 16.5 14.75 12l-4.5-4.5M14.5 12H4.75"/>',
    "pulse": '<path d="M2.75 12h3.5l2.5-6 4.5 12 2.5-6h5.5"/>',
    "ban": '<circle cx="12" cy="12" r="9"/><path d="m5.75 5.75 12.5 12.5"/>',
    "doc": '<path d="M14 2.75H7.25a2 2 0 0 0-2 2v14.5a2 2 0 0 0 2 2h9.5a2 2 0 0 0 2-2V7.5Z"/><path d="M14 2.75V7.5h4.75"/><path d="M8.75 12.5h6.5M8.75 16h4"/>',
    "seal": '<path d="m12 2.75 2.2 1.6 2.7-.1.8 2.6 2.2 1.6-.9 2.55.9 2.55-2.2 1.6-.8 2.6-2.7-.1-2.2 1.6-2.2-1.6-2.7.1-.8-2.6-2.2-1.6.9-2.55-.9-2.55 2.2-1.6.8-2.6 2.7.1Z"/><path d="m9 12 2 2 4-4"/>',
    "card": '<rect x="2.75" y="5.25" width="18.5" height="13.5" rx="2.75"/><path d="M2.75 10h18.5M6.75 15h3"/>',
    "download": '<path d="M12 3.75v11M7.5 10.75 12 15.25l4.5-4.5M4.75 19.25h14.5"/>',
    "link": '<path d="M10.5 13.5a4.25 4.25 0 0 0 6 0l3-3a4.25 4.25 0 0 0-6-6l-1.25 1.25"/><path d="M13.5 10.5a4.25 4.25 0 0 0-6 0l-3 3a4.25 4.25 0 0 0 6 6l1.25-1.25"/>',
    "chat": '<path d="M12 3.25a8.75 8.75 0 0 0-7.6 13.08L3.25 20.75l4.53-1.12A8.75 8.75 0 1 0 12 3.25Z"/><path d="M9.1 8.4c.32-.36.82-.3 1.02.12l.62 1.38c.13.3.06.64-.18.86l-.5.46a5.6 5.6 0 0 0 2.72 2.72l.46-.5c.22-.24.56-.31.86-.18l1.38.62c.42.2.48.7.12 1.02-.92.84-2.2 1.06-3.3.55a8.1 8.1 0 0 1-3.71-3.71c-.51-1.1-.29-2.38.55-3.3Z"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3.5 7 8.5 6 8.5-6"/>',
    "receipt": '<path d="M6.25 3.25h11.5v17.5l-2.9-1.75-2.85 1.75-2.85-1.75-2.9 1.75Z"/><path d="M9.25 8h5.5M9.25 11.5h5.5M9.25 15h3"/>',
}

templates = Jinja2Templates(directory=BASE_DIR / "templates")
templates.env.globals.update(
    app_name=settings.app_name,
    version=__version__,
    public_url=settings.public_url,
    severities=SEVERITIES,
    severity_labels=SEVERITY_LABELS,
    attack_labels=ATTACK_CATEGORIES,
    icons=ICONS,
    plan_state=plan_state,
    payment_provider_name=lambda: settings.payment_provider_name,
)


def _thousands(value: int | float | None) -> str:
    """1234567 → 1.234.567 (formato en español)."""
    if value is None:
        return "—"
    return f"{int(value):,}".replace(",", ".")


templates.env.filters["miles"] = _thousands
templates.env.filters["hace"] = ago


def render(request: Request, name: str, status_code: int = 200, **context: Any) -> HTMLResponse:
    context.setdefault("user", None)
    return templates.TemplateResponse(request, name, context, status_code=status_code)


def visitor_id(request: Request) -> str:
    return str(request.state.visitor_id)


def is_bot(request: Request) -> bool:
    user_agent = request.headers.get("user-agent", "")
    return not user_agent or BOT_USER_AGENT.search(user_agent) is not None


def is_staff(request: Request) -> bool:
    return request.cookies.get(STAFF_COOKIE) == "1"


def is_internal(request: Request) -> bool:
    """True si la visita no es de un cliente real (robot, prueba automática o el propio administrador)."""
    return is_staff(request) or is_bot(request)


_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_this_computer(request: Request) -> bool:
    """True solo si Keizo corre en tu computadora (PUBLIC_URL local) y la visita viene de ella misma (la conexión
    real, nunca un encabezado que se pueda inventar). Publicado en internet, siempre es False."""
    peer = request.client.host if request.client else ""
    return urlsplit(settings.public_url).hostname in _LOCAL_HOSTS and peer in ("127.0.0.1", "::1")


def client_ip(request: Request) -> str:
    if settings.trust_proxy:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "desconocido"


class RateLimiter:
    """Límite en memoria por clave: N acciones por ventana. Suficiente para una instancia."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: float) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            if len(self._hits) > 50_000:  # limpieza para no crecer sin control
                for stale in [k for k, v in self._hits.items() if not v]:
                    del self._hits[stale]
            return True


limiter = RateLimiter()
