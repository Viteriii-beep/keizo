"""Alertas por correo desde el panel del sitio: conectar el correo, confirmarlo con el código, pausar o quitar.

Todas las acciones vuelven a la página del sitio (#correo) con un aviso corto. Disponible en todos los planes.
"""

from __future__ import annotations

from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, Form, Request
from fastapi.responses import RedirectResponse

from ..deps import DbSession, RequiredUser
from ..models import Site, User
from ..services import email_alerts, sites
from ..web import client_ip, limiter

router = APIRouter(prefix="/panel/correo")
TextForm = Annotated[str, Form()]
SiteForm = Annotated[int, Form()]


def _back(db: DbSession, user: User, site_id: int, **params: str) -> RedirectResponse:
    site: Site | None = sites.get_user_site(db, user, site_id)
    if site is None:
        return RedirectResponse("/panel", status_code=303)
    query = "&".join(f"{key}={quote(value, safe='')}" for key, value in params.items())
    sep = "?" if query else ""
    return RedirectResponse(f"/panel/sitios/{site.id}{sep}{query}#correo", status_code=303)


@router.post("/conectar")
def connect(request: Request, db: DbSession, user: RequiredUser, site: SiteForm, email: TextForm = "") -> RedirectResponse:
    if not limiter.allow(f"mail-code:{user.id}", limit=5, window_seconds=600) or not limiter.allow(
        f"mail-code-ip:{client_ip(request)}", limit=15, window_seconds=3600
    ):
        return _back(db, user, site, correo_error="muchos")
    try:
        email_alerts.start(db, user, email)
    except email_alerts.EmailAlertError as exc:
        return _back(db, user, site, correo_error=str(exc) if exc.args else "no_disponible")
    return _back(db, user, site, correo="enviado")


@router.post("/verificar")
def verify(request: Request, db: DbSession, user: RequiredUser, site: SiteForm) -> RedirectResponse:
    """Envía un PIN al correo de registro del cliente para verificarlo y empezar a recibir los avisos."""
    if not limiter.allow(f"mail-code:{user.id}", limit=5, window_seconds=600) or not limiter.allow(
        f"mail-code-ip:{client_ip(request)}", limit=15, window_seconds=3600
    ):
        return _back(db, user, site, correo_error="muchos")
    try:
        email_alerts.start(db, user, user.email)
    except email_alerts.EmailAlertError as exc:
        return _back(db, user, site, correo_error=str(exc) if exc.args else "no_disponible")
    return _back(db, user, site, correo="enviado")


@router.post("/reenviar")
def resend(request: Request, db: DbSession, user: RequiredUser, site: SiteForm) -> RedirectResponse:
    """Manda un PIN nuevo al mismo correo que se está verificando (el anterior deja de servir)."""
    if not user.email_alert_pending:
        return _back(db, user, site)
    if not limiter.allow(f"mail-code:{user.id}", limit=5, window_seconds=600) or not limiter.allow(
        f"mail-code-ip:{client_ip(request)}", limit=15, window_seconds=3600
    ):
        return _back(db, user, site, correo_error="muchos")
    try:
        email_alerts.start(db, user, user.email_alert_pending)
    except email_alerts.EmailAlertError as exc:
        return _back(db, user, site, correo_error=str(exc) if exc.args else "no_disponible")
    return _back(db, user, site, correo="reenviado")


@router.post("/confirmar")
def confirm(db: DbSession, user: RequiredUser, tasks: BackgroundTasks, site: SiteForm, code: TextForm = "") -> RedirectResponse:
    try:
        email_alerts.confirm(db, user, code)
    except email_alerts.EmailAlertError as exc:
        return _back(db, user, site, correo_error=str(exc))
    if user.email_alert:
        tasks.add_task(email_alerts.send_welcome, user.email_alert)  # sale después de responder
    return _back(db, user, site, correo="conectado")


@router.post("/cambiar")
def change(db: DbSession, user: RequiredUser, site: SiteForm) -> RedirectResponse:
    email_alerts.cancel(db, user)
    return _back(db, user, site)


@router.post("/pausar")
def pause(db: DbSession, user: RequiredUser, site: SiteForm, paused: TextForm = "1") -> RedirectResponse:
    email_alerts.set_paused(db, user, paused == "1")
    return _back(db, user, site, correo="pausado" if paused == "1" else "reanudado")


@router.post("/quitar")
def remove(db: DbSession, user: RequiredUser, site: SiteForm) -> RedirectResponse:
    email_alerts.reset_to_account(db, user)
    return _back(db, user, site, correo="registro")
