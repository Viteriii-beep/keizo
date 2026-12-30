"""Panel del cliente: sus sitios, verificación, clave del agente y ataques bloqueados."""

from __future__ import annotations

import logging
import re
from functools import partial
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ..config import settings
from ..db import SessionLocal, utcnow
from ..deps import DbSession, RequiredUser
from ..models import Site, User
from ..scanner.platform import platform_for
from ..services import analytics, email_alerts, live, monitor, sites, whatsapp
from ..services.plans import plan_for, take_trial_notice
from ..services.protection import attacks_csv, blocked_count, site_dashboard
from ..services.verification import DNS_LABEL, NOT_FOUND_MESSAGE, WELL_KNOWN_PATH, meta_tag, record_value, short_code
from ..web import client_ip, is_internal, limiter, render, visitor_id


def _save_checks() -> None:
    """Antes de mostrar el panel se guardan las revisiones pendientes: siempre se ve lo último."""
    try:
        monitor.watcher.flush(SessionLocal)
    except Exception:
        logging.getLogger("kaizo.monitor").exception("No se pudieron guardar las revisiones pendientes")


router = APIRouter(prefix="/panel", dependencies=[Depends(_save_checks)])
TextForm = Annotated[str, Form()]


def _site_or_404(db: DbSession, user: User, site_id: int) -> Site:
    site = sites.get_user_site(db, user, site_id)
    if site is None:  # 404 también si es de otra persona: no revelamos que existe
        raise HTTPException(status_code=404)
    return site


def _activated_url(site: Site) -> str:
    """Al verificarse, el panel abre con la animación de "Protección activada"."""
    return f"/panel/sitios/{site.id}?activada=1"


def _render_verify(
    request: Request, db: DbSession, user: User, site: Site, error: str = "", status_code: int = 200
) -> HTMLResponse:
    return render(
        request,
        "panel/verify.html",
        status_code,
        user=user,
        site=site,
        domain=site.domain,
        record_value=record_value(site.verification_token),
        short_code=short_code(site.verification_token),
        meta_tag=meta_tag(site.verification_token),
        dns_label=DNS_LABEL,
        well_known_path=WELL_KNOWN_PATH,
        action=f"/panel/sitios/{site.id}/verificar",
        poll_url=f"/panel/sitios/{site.id}/verificacion.json",
        next_url=_activated_url(site),
        error=error,
        platform=platform_for(site.platform),
        platform_key=site.platform,
        watch=monitor.summary(db, site, utcnow()),
    )


def _render_panel(
    request: Request, db: DbSession, user: User, error: str = "", status_code: int = 200, link: str = ""
) -> HTMLResponse:
    now = utcnow()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    user_sites = sites.list_sites(db, user)
    uptimes = monitor.uptime_by_site(db, [site.id for site in user_sites], now)
    items = [
        {
            "site": site,
            "online": sites.agent_online(site, now),
            "blocked_today": blocked_count(db, site, today),
            "platform": platform_for(site.platform),
            "uptime": uptimes.get(site.id),
        }
        for site in user_sites
    ]
    return render(
        request,
        "panel/index.html",
        status_code,
        user=user,
        sites=items,
        error=error,
        link=link,
        plan=plan_for(user),
        trial_notice=take_trial_notice(db, user),
    )


@router.get("", response_class=HTMLResponse)
def panel(request: Request, db: DbSession, user: RequiredUser, error: str = "") -> HTMLResponse:
    return _render_panel(request, db, user, error)


@router.post("/sitios", response_model=None)
def add_site(request: Request, db: DbSession, user: RequiredUser, domain: TextForm = "") -> Response:
    """El usuario pega el link de su web y queda conectada: la visitamos, detectamos su plataforma
    y empieza la vigilancia 24/7. Luego solo falta confirmar que es suya."""
    probe = None
    if settings.monitor_enabled:
        if not limiter.allow(f"connect:{client_ip(request)}", limit=30, window_seconds=600):
            return _render_panel(request, db, user, "Demasiados intentos. Espera unos minutos.", 429, domain)
        probe = partial(monitor.check_site, allow_private=settings.allow_private_targets, timeout=monitor.CONNECT_TIMEOUT)
    try:
        site = sites.add_site(db, user, domain, probe=probe)
    except sites.SiteError as exc:
        return _render_panel(request, db, user, str(exc), 400, domain)
    analytics.track(db, "site_added", visitor_id(request), domain=site.domain, internal=is_internal(request))
    return RedirectResponse(f"/panel/sitios/{site.id}", status_code=303)


def _activating(request: Request, wa: str, n: str) -> str:
    """El número escrito, si en tu computadora la tarjeta debe mostrar el QR para activar el WhatsApp de Keizo."""
    from .whatsapp import can_activate_here

    return n if wa == "activar" and re.fullmatch(r"\d{8,15}", n) and can_activate_here(request) else ""


@router.get("/sitios/{site_id}", response_class=HTMLResponse)
def site_page(
    request: Request,
    db: DbSession,
    user: RequiredUser,
    site_id: int,
    wa: str = "",
    wa_error: str = "",
    n: str = "",
    correo: str = "",
    correo_error: str = "",
) -> HTMLResponse:
    """El panel de la web funciona desde que se conecta con el link (vigilancia 24/7 y Centro en vivo).
    Confirmar que es suya es un paso aparte que activa el sello, el agente y el análisis profundo."""
    site = _site_or_404(db, user, site_id)
    plan = plan_for(user)
    now = utcnow()
    dashboard = site_dashboard(db, site, now, history_days=plan.history_days)
    return render(
        request,
        "panel/site.html",
        user=user,
        site=site,
        dashboard=dashboard,
        plan=plan,
        platform=platform_for(site.platform),
        watch=monitor.summary(db, site, now),
        live=live.snapshot(db, site, now, plan.history_days),
        trial_notice=take_trial_notice(db, user),
        wa=whatsapp.panel_state(db, user, site, wa, wa_error, activate=_activating(request, wa, n)),
        correo=email_alerts.card_data(user, correo, correo_error),
    )


@router.get("/sitios/{site_id}/confirmar", response_model=None)
def confirm_page(request: Request, db: DbSession, user: RequiredUser, site_id: int) -> Response:
    site = _site_or_404(db, user, site_id)
    if site.verified_at is not None:
        return RedirectResponse(f"/panel/sitios/{site.id}", status_code=303)
    return _render_verify(request, db, user, site)


@router.get("/sitios/{site_id}/ataques.csv", response_model=None)
def export_attacks(request: Request, db: DbSession, user: RequiredUser, site_id: int) -> Response:
    site = _site_or_404(db, user, site_id)
    plan = plan_for(user)
    if not plan.csv_export:
        return render(
            request,
            "message.html",
            403,
            user=user,
            title="Función del plan Pro",
            message="Exportar el historial de ataques a Excel está incluido en el plan Pro.",
            link="/precios",
            link_text="Ver el plan Pro",
            icon_name="seal",
        )
    content = attacks_csv(db, site, utcnow(), plan.history_days)
    filename = f"ataques-{site.domain}.csv"
    return Response(
        "﻿" + content,  # BOM: Excel abre bien las tildes
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
    )


@router.post("/sitios/{site_id}/verificar", response_model=None)
def verify_site(request: Request, db: DbSession, user: RequiredUser, site_id: int) -> Response:
    site = _site_or_404(db, user, site_id)
    if site.verified_at is not None:
        return RedirectResponse(f"/panel/sitios/{site.id}", status_code=303)
    if not limiter.allow(f"verify:{client_ip(request)}", limit=20, window_seconds=600):
        return _render_verify(request, db, user, site, "Demasiados intentos. Espera unos minutos.", 429)
    if not sites.verify_site(db, site, allow_private=settings.allow_private_targets):
        return _render_verify(
            request,
            db,
            user,
            site,
            NOT_FOUND_MESSAGE,
        )
    analytics.track(db, "site_verified", visitor_id(request), domain=site.domain, internal=is_internal(request))
    return RedirectResponse(_activated_url(site), status_code=303)


@router.get("/sitios/{site_id}/verificacion.json")
def verification_status(request: Request, db: DbSession, user: RequiredUser, site_id: int) -> JSONResponse:
    """La página de verificación consulta esto sola cada pocos segundos."""
    site = _site_or_404(db, user, site_id)
    if site.verified_at is not None:
        return JSONResponse({"verified": True})
    if not limiter.allow(f"verify-poll:{site.id}", limit=60, window_seconds=600):
        return JSONResponse({"verified": False, "retry": True}, status_code=429)
    if not sites.verify_site(db, site, allow_private=settings.allow_private_targets):
        return JSONResponse({"verified": False})
    analytics.track(db, "site_verified", visitor_id(request), domain=site.domain, internal=is_internal(request))
    return JSONResponse({"verified": True})


@router.get("/sitios/{site_id}/en-vivo.json")
def live_updates(
    db: DbSession,
    user: RequiredUser,
    site_id: int,
    a: Annotated[int, Query(ge=0)] = 0,
    c: Annotated[int, Query(ge=0)] = 0,
) -> JSONResponse:
    """El Centro en vivo consulta esto cada 2 s: lo nuevo desde su cursor (a = ataques, c = revisiones)."""
    site = _site_or_404(db, user, site_id)
    if not limiter.allow(f"live:{site.id}", limit=120, window_seconds=60):
        return JSONResponse({"detail": "Demasiadas consultas"}, status_code=429, headers={"Retry-After": "10"})
    now = utcnow()
    monitor.watch_live(db, site, now)
    updates = live.updates(db, site, a, c, now, plan_for(user).history_days)
    return JSONResponse(updates, headers={"Cache-Control": "no-store"})


@router.post("/sitios/{site_id}/eliminar")
def delete_site(db: DbSession, user: RequiredUser, site_id: int) -> JSONResponse:
    """Elimina una web del panel (se pide al mantener presionada su tarjeta, tras el plazo de «Deshacer»)."""
    sites.delete_site(db, _site_or_404(db, user, site_id))
    return JSONResponse({"ok": True})


@router.post("/sitios/{site_id}/clave", response_model=None)
def create_api_key(request: Request, db: DbSession, user: RequiredUser, site_id: int) -> Response:
    site = _site_or_404(db, user, site_id)
    replaced = site.api_key_hash is not None
    try:
        key = sites.issue_api_key(db, site)
    except sites.SiteError:
        return RedirectResponse(f"/panel/sitios/{site.id}", status_code=303)
    response = render(request, "panel/api_key.html", user=user, site=site, api_key=key, replaced=replaced)
    response.headers["Cache-Control"] = "no-store"  # la clave no debe quedar en la caché del navegador
    return response
