"""Panel de métricas del dueño de Keizo (protegido con usuario y contraseña).

Se entra con una pantalla con el diseño de Keizo (no con la ventana gris del navegador). Al entrar,
el navegador recibe una sesión firmada que dura ADMIN_SESSION_HOURS; si cambias ADMIN_PASSWORD en el
.env, todas las sesiones abiertas dejan de valer. Usuario y clave por HTTP Basic siguen sirviendo
para scripts.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from ..config import settings
from ..deps import DbSession
from ..services import mail_config, mailer, wa_link, whatsapp
from ..services.metrics import dashboard
from ..web import STAFF_COOKIE, client_ip, limiter, render

router = APIRouter()
basic_auth = HTTPBasic(auto_error=False)
TextForm = Annotated[str, Form()]
Credentials = Annotated[HTTPBasicCredentials | None, Depends(basic_auth)]

ADMIN_COOKIE = "kz_admin"
ADMIN_SESSION_HOURS = 12


def _session_key() -> bytes:
    """Clave para firmar la sesión del dueño, derivada de su usuario y contraseña."""
    material = f"kaizo-admin|{settings.admin_user}|{settings.admin_password}".encode()
    return hashlib.sha256(material).digest()


def _sign(expires: int) -> str:
    return hmac.new(_session_key(), f"admin|{expires}".encode(), hashlib.sha256).hexdigest()


def _new_session() -> str:
    expires = int(time.time()) + ADMIN_SESSION_HOURS * 3600
    return f"{expires}.{_sign(expires)}"


def _valid_session(token: str | None) -> bool:
    if not token or len(token) > 100 or "." not in token:
        return False
    raw_expires, signature = token.split(".", 1)
    if not raw_expires.isdigit() or int(raw_expires) < time.time():
        return False
    return hmac.compare_digest(signature, _sign(int(raw_expires)))


def _valid_password(user: str, password: str) -> bool:
    assert settings.admin_password  # comprobado antes de llamar
    return bool(
        secrets.compare_digest(user.encode(), settings.admin_user.encode())
        & secrets.compare_digest(password.encode(), settings.admin_password.encode())
    )


def _login_page(request: Request, status_code: int, error: str = "", user: str = "") -> HTMLResponse:
    response = render(request, "admin_login.html", status_code, error=error, admin_name=user)
    response.headers["Cache-Control"] = "no-store"
    return response


def _disabled(request: Request) -> HTMLResponse:
    return render(
        request,
        "message.html",
        503,
        title="Panel desactivado",
        message="Define ADMIN_PASSWORD en el archivo .env para activar tus métricas.",
        link="/",
        link_text="Volver al inicio",
        icon_name="lock",
    )


def _authorized(request: Request, credentials: HTTPBasicCredentials | None) -> bool:
    if not settings.admin_password:
        return False
    by_basic = credentials is not None and _valid_password(credentials.username, credentials.password)
    return by_basic or _valid_session(request.cookies.get(ADMIN_COOKIE))


def _set_session(response: Response) -> None:
    response.set_cookie(
        ADMIN_COOKIE,
        _new_session(),
        max_age=ADMIN_SESSION_HOURS * 3600,
        path="/admin",
        httponly=True,
        samesite="strict",
        secure=settings.secure_cookies,
    )


def _whatsapp_state() -> dict[str, object]:
    """El WhatsApp desde el que Keizo envía los códigos y los avisos (para el panel del dueño). Lo normal es la
    API oficial de Meta (sin QR, desde «Conecta Keizo con WhatsApp»); vincular un número con QR es opcional."""
    return {**wa_link.status(), "provider": whatsapp.provider(), "number": whatsapp.pretty(wa_link.number())}


def _mail_state(notice: str = "", error: str = "") -> dict[str, object]:
    """El correo (SMTP) desde el que Keizo envía los avisos a los clientes (para el panel del dueño)."""
    cfg = mail_config.get()
    return {
        "enabled": mail_config.enabled(),
        "source": mail_config.source(),  # entorno / base / ninguna
        "from_env": mail_config.source() == "entorno",
        "host": cfg["host"] or "smtp.gmail.com",
        "port": cfg["port"] or 465,
        "user": cfg["user"],
        "from_name": cfg["from_name"] or "Keizo",
        "has_password": bool(cfg["password"]),
        "notice": notice,
        "error": error,
    }


@router.get("/admin", response_class=HTMLResponse)
def admin(request: Request, db: DbSession, credentials: Credentials) -> HTMLResponse:
    if not settings.admin_password:
        return _disabled(request)
    if not _authorized(request, credentials):
        if credentials is not None and not limiter.allow(f"admin:{client_ip(request)}", 10, 600):
            return _login_page(request, 429, "Demasiados intentos. Espera unos minutos.")
        return _login_page(request, 401, "Usuario o contraseña incorrectos." if credentials is not None else "")
    mail = _mail_state(request.query_params.get("correo", ""), request.query_params.get("correo_error", ""))
    response = render(request, "admin.html", d=dashboard(db), w=_whatsapp_state(), mail=mail)
    # Marca este navegador como del equipo: sus visitas no cuentan en las métricas.
    response.set_cookie(STAFF_COOKIE, "1", max_age=365 * 24 * 3600, httponly=True, samesite="lax", secure=settings.secure_cookies)
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/admin", response_model=None)
def admin_login(request: Request, user: TextForm = "", password: TextForm = "") -> Response:
    if not settings.admin_password:
        return _disabled(request)
    if not limiter.allow(f"admin:{client_ip(request)}", 10, 600):
        return _login_page(request, 429, "Demasiados intentos. Espera unos minutos.", user)
    if not _valid_password(user, password):
        return _login_page(request, 401, "Usuario o contraseña incorrectos.", user)
    response = RedirectResponse("/admin", status_code=303)
    _set_session(response)
    return response


@router.post("/admin/salir")
def admin_logout() -> RedirectResponse:
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(ADMIN_COOKIE, path="/admin")
    response.delete_cookie(ADMIN_COOKIE, path="/")  # por si quedó una sesión de la versión anterior
    return response


# ------------------------------------------- WhatsApp de Keizo (vinculado por QR)
def _can_see_link(request: Request, credentials: HTTPBasicCredentials | None) -> bool:
    """El QR da acceso a enviar como ese número: solo el dueño."""
    return _authorized(request, credentials)


@router.post("/admin/whatsapp/vincular")
def whatsapp_link(request: Request, credentials: Credentials) -> RedirectResponse:
    if _authorized(request, credentials):
        wa_link.start()
    return RedirectResponse("/admin#whatsapp", status_code=303)


@router.post("/admin/whatsapp/codigo")
def whatsapp_pair_code(request: Request, credentials: Credentials, phone: TextForm = "") -> RedirectResponse:
    """Vincula por número: WhatsApp da un código para «Vincular con número de teléfono» (sin escanear QR)."""
    if _authorized(request, credentials):
        digits = "".join(c for c in phone if c.isdigit())
        if digits:
            wa_link.start_phone(digits)
            # Se espera un momento a que WhatsApp entregue el código, para mostrarlo ya en la página.
            for _ in range(30):  # hasta ~15 s
                state = wa_link.status()
                if state.get("pair_code") or state["status"] in ("on", "error"):
                    break
                time.sleep(0.5)
    return RedirectResponse("/admin#whatsapp", status_code=303)


@router.post("/admin/whatsapp/desvincular")
def whatsapp_unlink(request: Request, credentials: Credentials) -> RedirectResponse:
    if _authorized(request, credentials):
        wa_link.unlink()
    return RedirectResponse("/admin#whatsapp", status_code=303)


@router.get("/admin/whatsapp/estado")
def whatsapp_link_state(request: Request, credentials: Credentials) -> JSONResponse:
    """Para que la página cambie el QR (WhatsApp lo renueva cada ~20 s) y se actualice al vincular."""
    if not _can_see_link(request, credentials):
        return JSONResponse({"error": "no autorizado"}, status_code=401)
    state = wa_link.status()
    body = {
        "status": state["status"],
        "qr": bool(state["qr"]),
        "qr_at": state["qr_at"],
        "error": state["error"],
        "pair_code": state.get("pair_code") or None,
    }
    return JSONResponse(body, headers={"Cache-Control": "no-store"})


@router.get("/admin/whatsapp/qr.svg")
def whatsapp_qr(request: Request, credentials: Credentials) -> Response:
    if not _can_see_link(request, credentials):
        return Response(status_code=401)
    svg = wa_link.qr_svg()
    if svg is None:
        return Response(status_code=404, headers={"Cache-Control": "no-store"})
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "no-store"})


# ------------------------------------------- Correo (SMTP) desde el que Keizo avisa a los clientes
@router.post("/admin/correo", response_model=None)
def admin_mail_save(
    request: Request,
    db: DbSession,
    credentials: Credentials,
    host: TextForm = "",
    port: TextForm = "465",
    user: TextForm = "",
    password: TextForm = "",
    from_name: TextForm = "Keizo",
) -> Response:
    if not _authorized(request, credentials):
        return RedirectResponse("/admin", status_code=303)
    p = int(port) if port.strip().isdigit() else 465
    mail_config.save(db, host=host, port=p, user=user, password=password, mail_from=user, from_name=from_name)
    return RedirectResponse("/admin?correo=guardado#correo", status_code=303)


@router.post("/admin/correo/prueba", response_model=None)
def admin_mail_test(request: Request, credentials: Credentials) -> Response:
    """Envía un correo de prueba a la propia dirección configurada, para confirmar que llega de verdad."""
    if not _authorized(request, credentials):
        return RedirectResponse("/admin", status_code=303)
    cfg = mail_config.get()
    to = str(cfg["from"] or cfg["user"])
    if not mailer.available() or not to:
        return RedirectResponse("/admin?correo_error=sin_config#correo", status_code=303)
    from ..services import email_templates

    inner = email_templates.paragraphs(
        "Esta es una prueba de Keizo. Si ves este correo con el diseño gris titanio y el logo, el envío de "
        "avisos a tus clientes está funcionando correctamente."
    )
    html = email_templates.shell("Prueba de correo de Keizo", "El correo de Keizo funciona", inner, email_templates.GREEN, badge="Todo bien")
    sent, _ = mailer.send(to, "Prueba de correo de Keizo ✓", "Prueba de correo de Keizo. El envío funciona.", html=html)
    return RedirectResponse(f"/admin?correo={'prueba_ok' if sent else 'prueba_falla'}#correo", status_code=303)


@router.post("/admin/correo/quitar", response_model=None)
def admin_mail_clear(request: Request, db: DbSession, credentials: Credentials) -> Response:
    if not _authorized(request, credentials):
        return RedirectResponse("/admin", status_code=303)
    mail_config.clear(db)
    return RedirectResponse("/admin?correo=quitado#correo", status_code=303)
