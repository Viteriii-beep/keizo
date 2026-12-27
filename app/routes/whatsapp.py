"""Alertas por SMS o WhatsApp desde el Centro en vivo: conectar el número, confirmarlo, pausar o quitar.

Todas las acciones vuelven a la página del sitio desde donde se hicieron (#whatsapp) con un aviso corto.
Disponible en todos los planes, también en el Gratis.
"""

from __future__ import annotations

import re
from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from ..config import settings
from ..deps import DbSession, RequiredUser
from ..models import Site, User
from ..services import sites, wa_link, whatsapp
from ..web import client_ip, is_this_computer, limiter

router = APIRouter(prefix="/panel/whatsapp")
TextForm = Annotated[str, Form()]
SiteForm = Annotated[int, Form()]


def _back(db: DbSession, user: User, site_id: int, **params: str) -> RedirectResponse:
    site: Site | None = sites.get_user_site(db, user, site_id)
    if site is None:  # nunca se vuelve a una web ajena
        return RedirectResponse("/panel", status_code=303)
    query = "&".join(f"{key}={value}" for key, value in params.items())
    return RedirectResponse(f"/panel/sitios/{site.id}?{query}#whatsapp", status_code=303)


@router.post("/conectar")
def connect(
    request: Request,
    db: DbSession,
    user: RequiredUser,
    site: SiteForm,
    country: TextForm = "",
    number: TextForm = "",
) -> RedirectResponse:
    try:
        to = whatsapp.normalize(country, number)
        if is_this_computer(request) and whatsapp.is_keizo_number(to):
            # En tu computadora, tu número es el mismo WhatsApp de Keizo (vinculado escaneando con ese teléfono):
            # se conecta al instante, sin QR ni límite de intentos (no se envía ningún código). También en el
            # segundo en que lo acabas de escanear, mientras WhatsApp termina de conectar.
            whatsapp.connect_direct(db, user, to)
            return _back(db, user, site, wa="conectado")
    except whatsapp.WhatsAppError as exc:
        return _back(db, user, site, wa_error=exc.code)
    if not limiter.allow(f"wa-code:{user.id}", limit=5, window_seconds=600) or not limiter.allow(
        f"wa-code-ip:{client_ip(request)}", limit=15, window_seconds=3600
    ):
        return _back(db, user, site, wa_error="muchos")
    try:
        if whatsapp.scan_mode():  # WhatsApp de Keizo vinculado: la tarjeta muestra el QR para conectar
            whatsapp.start_link(db, user, country, number)
            return _back(db, user, site)
        whatsapp.start_verification(db, user, country, number)
    except whatsapp.WhatsAppError as exc:
        if exc.code == "no_disponible" and can_activate_here(request) and sites.get_user_site(db, user, site):
            # En tu computadora: el QR para activar el WhatsApp de Keizo aparece ahí mismo, en la tarjeta.
            wa_link.start()
            return _back(db, user, site, wa="activar", n=whatsapp.normalize(country, number))
        return _back(db, user, site, wa_error=exc.code)
    return _back(db, user, site, wa="enviado")


def can_activate_here(request: Request) -> bool:
    """El WhatsApp de Keizo se puede activar desde la tarjeta solo en tu computadora (nunca publicado)."""
    return is_this_computer(request) and wa_link.installed() and settings.whatsapp_link_enabled and not settings.whatsapp_live


@router.get("/activar/estado")
def activate_state(request: Request, user: RequiredUser, n: str = "") -> JSONResponse:
    """La tarjeta pregunta cada segundo: el QR nuevo (WhatsApp lo cambia cada ~20 s) o si ya quedó vinculado.
    n: el número que escribiste; si es el que se acaba de escanear, ya se puede seguir (sin esperar a que
    WhatsApp termine de conectar)."""
    if not can_activate_here(request):
        return JSONResponse({"error": "no disponible"}, status_code=404)
    state = wa_link.status()
    if state["status"] not in ("qr", "starting", "on"):
        wa_link.start()  # el QR venció mientras la página seguía abierta: se pide uno nuevo
        state = wa_link.status()
    digits = re.sub(r"\D", "", n)
    ready = whatsapp.available() or (len(digits) >= 8 and whatsapp.is_keizo_number(digits))
    body = {"status": state["status"], "qr_at": state["qr_at"] if state["qr"] else None, "ready": ready}
    return JSONResponse(body, headers={"Cache-Control": "no-store"})


@router.get("/activar.svg")
def activate_qr(request: Request, user: RequiredUser) -> Response:
    svg = wa_link.qr_svg() if can_activate_here(request) else None
    if svg is None:
        return Response(status_code=404)
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "no-store"})


@router.get("/qr.svg")
def link_qr(user: RequiredUser) -> Response:
    """El QR de un solo uso de esta cuenta: abre WhatsApp con el mensaje listo para Keizo."""
    svg = whatsapp.link_qr_svg(user) if whatsapp.card_state(user, whatsapp.scan_mode()) == "scan" else None
    if svg is None:
        return Response(status_code=404)
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "no-store"})


@router.get("/estado")
def link_state(user: RequiredUser) -> JSONResponse:
    """La tarjeta pregunta cada 2 s si ya llegó el mensaje del QR (y entonces se actualiza sola)."""
    state = whatsapp.card_state(user, whatsapp.scan_mode())
    return JSONResponse({"state": state}, headers={"Cache-Control": "no-store"})


@router.post("/confirmar")
def confirm(db: DbSession, user: RequiredUser, site: SiteForm, code: TextForm = "") -> RedirectResponse:
    try:
        whatsapp.confirm(db, user, code)
    except whatsapp.WhatsAppError as exc:
        return _back(db, user, site, wa_error=exc.code)
    return _back(db, user, site, wa="conectado")


@router.post("/cambiar")
def change(db: DbSession, user: RequiredUser, site: SiteForm) -> RedirectResponse:
    whatsapp.cancel(db, user)
    return _back(db, user, site)


@router.post("/pausar")
def pause(db: DbSession, user: RequiredUser, site: SiteForm, paused: TextForm = "1") -> RedirectResponse:
    whatsapp.set_paused(db, user, paused == "1")
    return _back(db, user, site, wa="pausado" if paused == "1" else "reanudado")


@router.post("/quitar")
def remove(db: DbSession, user: RequiredUser, site: SiteForm) -> RedirectResponse:
    whatsapp.disconnect(db, user)
    return _back(db, user, site, wa="quitado")
