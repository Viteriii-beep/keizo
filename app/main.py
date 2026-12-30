"""Punto de entrada: crea la aplicación FastAPI de Keizo."""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from urllib.parse import quote

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .config import settings
from .db import SessionLocal, init_db
from .deps import LoginRequiredError
from .middleware import security_middleware
from .routes import account, admin, agent_api, billing, dashboard, public, whatsapp
from .routes import email_alerts as email_routes
from .services import monitor, paypal, plans, wa_link
from .services import whatsapp as whatsapp_alerts
from .web import BASE_DIR, render

_ERROR_PAGES = {
    404: ("No encontramos esa página", "Puede que el enlace esté mal escrito o que la página ya no exista.", "search"),
    401: ("Necesitas iniciar sesión", "Esta sección es privada.", "lock"),
    429: ("Espera un momento", "Hiciste demasiadas solicitudes seguidas. Intenta de nuevo en unos minutos.", "clock"),
    503: ("No disponible", "Esta sección no está activa en este momento.", "alert"),
}


PAYPAL_SYNC_EVERY = 3 * 60 * 60  # segundos


def _paypal_tick() -> None:
    client = paypal.get_client()
    if client is not None:
        client.warm_up()  # el acceso dura ~9 h y se renueva cada 3 h: un clic en "Suscribirme" nunca lo espera
    with SessionLocal() as db:
        checked = paypal.sync_due(db)
    if checked:
        logging.getLogger("kaizo.paypal").info("Renovaciones de PayPal revisadas: %s", checked)


async def _paypal_renewals() -> None:
    """Mantiene lista la conexión con PayPal y revisa las suscripciones por vencer (aunque no lleguen webhooks)."""
    while True:
        try:
            await run_in_threadpool(_paypal_tick)
        except Exception:  # la revisión nunca debe tumbar el servidor
            logging.getLogger("kaizo.paypal").exception("Falló la revisión de renovaciones de PayPal")
        await asyncio.sleep(PAYPAL_SYNC_EVERY)


MONITOR_TICK = 30  # segundos; cada sitio se revisa cada 5 min, o cada ~30 s si su dueño mira el Centro en vivo


async def _watch_sites() -> None:
    """Vigilancia 24/7 de todas las webs conectadas."""
    while True:
        try:
            await run_in_threadpool(monitor.watcher.run_round, SessionLocal, allow_private=settings.allow_private_targets)
        except Exception:  # la vigilancia nunca debe tumbar el servidor
            logging.getLogger("kaizo.monitor").exception("Falló una ronda de vigilancia")
        await asyncio.sleep(MONITOR_TICK)


WHATSAPP_TICK = 15  # segundos: cada cuánto se revisa si un atacante avisado ya se rindió


async def _whatsapp_follow_ups() -> None:
    """Envía "Amenaza neutralizada" cuando el atacante de un combate avisado deja de intentar."""
    while True:
        try:
            await run_in_threadpool(whatsapp_alerts.follow_open_fights)
        except Exception:  # un aviso nunca debe tumbar el servidor
            logging.getLogger("kaizo.whatsapp").exception("Falló la revisión de avisos de WhatsApp")
        await asyncio.sleep(WHATSAPP_TICK)


STAY_AWAKE_EVERY = 10 * 60  # segundos: Render duerme los servicios gratuitos tras 15 min sin visitas


async def _stay_awake() -> None:
    """Dormido no se vigila nada: en Render, Keizo visita su propia dirección pública (/health no usa la base)."""
    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": "Keizo-keepalive"}) as client:
        while True:
            await asyncio.sleep(STAY_AWAKE_EVERY)
            try:
                await client.get(f"{settings.public_url}/health")
            except httpx.HTTPError as exc:
                logging.getLogger("kaizo").warning("No se pudo visitar la propia dirección: %s", type(exc).__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_db()
    tasks = [asyncio.create_task(_whatsapp_follow_ups())]
    if paypal.is_configured():
        tasks.append(asyncio.create_task(_paypal_renewals()))
    if settings.monitor_enabled:
        tasks.append(asyncio.create_task(_watch_sites()))
    if os.getenv("RENDER"):
        tasks.append(asyncio.create_task(_stay_awake()))
    if settings.whatsapp_link_enabled and not settings.whatsapp_live:
        wa_link.restore_session()  # recupera la sesión guardada en la base si el disco se borró al reiniciar
        if wa_link.has_session():
            wa_link.start()  # el WhatsApp vinculado desde /admin se reconecta solo (en segundo plano)
    yield
    for task in tasks:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
    try:
        await run_in_threadpool(monitor.watcher.flush, SessionLocal)  # lo revisado y aún sin guardar
    except Exception:
        logging.getLogger("kaizo.monitor").exception("No se pudieron guardar las últimas revisiones")
    wa_link.stop()


async def _login_required(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, LoginRequiredError)
    return RedirectResponse(f"/entrar?next={quote(exc.next_path)}", status_code=303)


async def _http_error(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, StarletteHTTPException)
    headers = getattr(exc, "headers", None)
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=headers)
    title, message, icon_name = _ERROR_PAGES.get(
        exc.status_code, ("Algo salió mal", "Ocurrió un error inesperado. Intenta de nuevo.", "alert")
    )
    response = render(
        request,
        "message.html",
        exc.status_code,
        title=title,
        message=message,
        link="/",
        link_text="Ir al inicio",
        icon_name=icon_name,
    )
    if headers:
        response.headers.update(headers)
    return response


def create_app() -> FastAPI:
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.middleware("http")(security_middleware)
    app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
    for module in (public, account, dashboard, billing, agent_api, admin, whatsapp, email_routes):
        app.include_router(module.router)
    app.add_exception_handler(LoginRequiredError, _login_required)
    app.add_exception_handler(StarletteHTTPException, _http_error)
    return app


app = create_app()
