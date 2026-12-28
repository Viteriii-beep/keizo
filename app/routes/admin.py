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
from ..db import utcnow
from ..deps import DbSession
from ..services import email_templates, mail_config, mailer, owner, wa_link
from ..services.accounts import normalize_email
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


def _mail_state(db: DbSession, notice: str = "", error: str = "", url: str = "", sender: str = "") -> dict[str, object]:
    """El correo desde el que Keizo envía los avisos a los clientes (para el panel del dueño)."""
    cfg = mail_config.get()
    connected = bool(cfg["script_url"])
    return {
        "enabled": mail_config.enabled(),
        "connected": connected,
        "from": sender or cfg["from"],
        "url": url,
        "code": "" if connected else mail_config.script_code(db),
        "notice": notice,
        "error": error,
    }


def _admin_page(request: Request, db: DbSession, mail: dict[str, object]) -> HTMLResponse:
    response = render(
        request,
        "admin.html",
        d=dashboard(db, base=owner.metrics_since(db)),
        mail=mail,
        google={"code": owner.google_code(db), "notice": request.query_params.get("google", "")},
    )
    # Marca este navegador como del equipo: sus visitas no cuentan en las métricas.
    response.set_cookie(STAFF_COOKIE, "1", max_age=365 * 24 * 3600, httponly=True, samesite="lax", secure=settings.secure_cookies)
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/admin", response_class=HTMLResponse)
def admin(request: Request, db: DbSession, credentials: Credentials) -> HTMLResponse:
    if not settings.admin_password:
        return _disabled(request)
    if not _authorized(request, credentials):
        if credentials is not None and not limiter.allow(f"admin:{client_ip(request)}", 10, 600):
            return _login_page(request, 429, "Demasiados intentos. Espera unos minutos.")
        return _login_page(request, 401, "Usuario o contraseña incorrectos." if credentials is not None else "")
    return _admin_page(request, db, _mail_state(db, notice=request.query_params.get("correo", "")))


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


# ------------------------------------------- Métricas en vivo, empezar de 0 y Google
@router.get("/admin/metricas", response_model=None)
def live_metrics(request: Request, db: DbSession, credentials: Credentials) -> Response:
    """Solo las cifras: la página las pide sola cada pocos segundos."""
    if not _authorized(request, credentials):
        return Response(status_code=401)
    response = render(request, "partials/metrics.html", d=dashboard(db, base=owner.metrics_since(db)))
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/admin/metricas/cero")
def metrics_from_zero(request: Request, db: DbSession, credentials: Credentials) -> RedirectResponse:
    """El panel vuelve a contar desde ahora. No borra nada: «Ver todo el historial» lo trae de vuelta."""
    if _authorized(request, credentials):
        owner.set_metrics_since(db, utcnow())
    return RedirectResponse("/admin#metricas", status_code=303)


@router.post("/admin/metricas/todo")
def metrics_all(request: Request, db: DbSession, credentials: Credentials) -> RedirectResponse:
    if _authorized(request, credentials):
        owner.set_metrics_since(db, None)
    return RedirectResponse("/admin#metricas", status_code=303)


@router.post("/admin/google")
def google_tag(request: Request, db: DbSession, credentials: Credentials, code: TextForm = "") -> RedirectResponse:
    """Guarda la etiqueta de verificación de Search Console; la portada la muestra al instante."""
    if not _authorized(request, credentials):
        return RedirectResponse("/admin", status_code=303)
    result = "listo" if owner.save_google_code(db, code) else "error"
    return RedirectResponse(f"/admin?google={result}#google", status_code=303)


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


# ------------------------------------------- Correo desde el que Keizo avisa a los clientes
def _test_email() -> tuple[str, str, str]:
    text = "Los correos de Keizo funcionan. Desde aquí saldrán los códigos y los avisos de seguridad a tus clientes."
    inner = email_templates.paragraphs(text)
    green = email_templates.GREEN
    html = email_templates.shell("Correo conectado", inner, green, badge="Todo bien")
    return "Correo de Keizo conectado", text, html


@router.post("/admin/correo", response_model=None)
def admin_mail_save(
    request: Request, db: DbSession, credentials: Credentials, sender: TextForm = "", script_url: TextForm = ""
) -> Response:
    """Conecta el script de Google. Solo se guarda si un correo de prueba sale de verdad."""
    if not _authorized(request, credentials):
        return RedirectResponse("/admin", status_code=303)
    url = script_url.strip()
    try:
        to = normalize_email(sender)
    except Exception:
        return _admin_page(request, db, _mail_state(db, error="Escribe un correo válido.", url=url, sender=sender))
    if not mail_config.SCRIPT_URL_RE.fullmatch(url):
        error = "Ese enlace no es el de la aplicación web. Empieza con https://script.google.com/macros/s/ y termina en /exec."
        return _admin_page(request, db, _mail_state(db, error=error, url=url, sender=to))
    mail_config.script_code(db)  # asegura que exista la clave
    sent, detail = mailer.send_script(url, mail_config.get()["script_token"], to, *_test_email())
    if not sent:
        return _admin_page(request, db, _mail_state(db, error=f"No se pudo enviar la prueba: {detail}.", url=url, sender=to))
    mail_config.save(db, url, to)
    return RedirectResponse("/admin?correo=conectado#correo", status_code=303)


@router.post("/admin/correo/prueba", response_model=None)
def admin_mail_test(request: Request, db: DbSession, credentials: Credentials) -> Response:
    """Envía una prueba al propio correo de Keizo."""
    if not _authorized(request, credentials):
        return RedirectResponse("/admin", status_code=303)
    sent, detail = mailer.send(mail_config.get()["from"], *_test_email())
    if not sent:
        return _admin_page(request, db, _mail_state(db, error=f"No se pudo enviar la prueba: {detail}."))
    return RedirectResponse("/admin?correo=prueba#correo", status_code=303)


@router.post("/admin/correo/quitar", response_model=None)
def admin_mail_clear(request: Request, db: DbSession, credentials: Credentials) -> Response:
    if _authorized(request, credentials):
        mail_config.clear(db)
    return RedirectResponse("/admin#correo", status_code=303)
