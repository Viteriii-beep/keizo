"""Crear cuenta, iniciar y cerrar sesión."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..config import settings
from ..deps import CurrentUser, DbSession
from ..models import User
from ..services import accounts, analytics
from ..web import SESSION_COOKIE, client_ip, is_internal, limiter, render, visitor_id

router = APIRouter()
TextForm = Annotated[str, Form()]


def _safe_next(next_path: str) -> str:
    """Solo redirige a rutas internas (evita redirecciones abiertas a sitios falsos)."""
    if next_path.startswith("/") and not next_path.startswith("//") and "\\" not in next_path:
        return next_path
    return "/panel"


def _login_response(db: DbSession, user: User, next_path: str) -> RedirectResponse:
    token = accounts.start_session(db, user, settings.session_days)
    response = RedirectResponse(_safe_next(next_path), status_code=303)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.session_days * 24 * 3600,
        httponly=True,
        samesite="lax",
        secure=settings.secure_cookies,
    )
    return response


@router.get("/registro", response_model=None)
def register_page(request: Request, user: CurrentUser, next: str = "") -> Response:
    if user is not None:
        return RedirectResponse("/panel", status_code=303)
    return render(request, "account/register.html", next=next)


@router.post("/registro", response_model=None)
def register(request: Request, db: DbSession, email: TextForm = "", password: TextForm = "", next: TextForm = "") -> Response:
    if not limiter.allow(f"signup:{client_ip(request)}", limit=5, window_seconds=3600):
        return render(request, "account/register.html", 429, email=email, next=next, error="Demasiados intentos. Espera un rato.")
    try:
        user = accounts.create_user(db, email, password)
    except accounts.AccountError as exc:
        return render(request, "account/register.html", 400, email=email, next=next, error=str(exc))
    analytics.track(db, "signup", visitor_id(request), internal=is_internal(request))
    return _login_response(db, user, next or "/panel")


@router.get("/entrar", response_model=None)
def login_page(request: Request, user: CurrentUser, next: str = "") -> Response:
    if user is not None:
        return RedirectResponse(_safe_next(next), status_code=303)
    return render(request, "account/login.html", next=next)


@router.post("/entrar", response_model=None)
def login(request: Request, db: DbSession, email: TextForm = "", password: TextForm = "", next: TextForm = "") -> Response:
    if not limiter.allow(f"login:{client_ip(request)}", limit=10, window_seconds=600):
        return render(
            request, "account/login.html", 429, email=email, next=next, error="Demasiados intentos. Espera unos minutos."
        )
    user = accounts.authenticate(db, email, password)
    if user is None:
        return render(request, "account/login.html", 400, email=email, next=next, error="Correo o contraseña incorrectos.")
    return _login_response(db, user, next or "/panel")


@router.post("/salir")
def logout(request: Request, db: DbSession) -> RedirectResponse:
    accounts.end_session(db, request.cookies.get(SESSION_COOKIE))
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response
