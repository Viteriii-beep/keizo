"""Cuentas de usuario y sesiones."""

from __future__ import annotations

import re
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..db import utcnow
from ..models import User, UserSession
from ..security import DUMMY_PASSWORD_HASH, hash_password, hash_token, new_session_token, verify_password
from .plans import start_trial

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s.]{1,63}(?:\.[^@\s.]{1,63})+$")
MIN_PASSWORD = 10
MAX_PASSWORD = 128


class AccountError(ValueError):
    """Error con un mensaje listo para mostrar al usuario."""


def normalize_email(raw: str) -> str:
    email = (raw or "").strip().lower()
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise AccountError("Escribe un correo válido, por ejemplo: ana@minegocio.com")
    return email


def validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise AccountError(f"La contraseña debe tener al menos {MIN_PASSWORD} caracteres.")
    if len(password) > MAX_PASSWORD:
        raise AccountError("La contraseña es demasiado larga.")


def create_user(db: Session, email: str, password: str) -> User:
    email = normalize_email(email)
    validate_password(password)
    if db.scalar(select(User.id).where(User.email == email)) is not None:
        raise AccountError("Ya existe una cuenta con ese correo. Inicia sesión.")
    user = User(email=email, password_hash=hash_password(password))
    start_trial(user)
    db.add(user)
    db.commit()
    return user


def authenticate(db: Session, email: str, password: str) -> User | None:
    try:
        email = normalize_email(email)
    except AccountError:
        verify_password(password, DUMMY_PASSWORD_HASH)
        return None
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        verify_password(password, DUMMY_PASSWORD_HASH)  # mismo tiempo de respuesta
        return None
    if not verify_password(password, user.password_hash):
        return None
    user.last_login_at = utcnow()
    db.commit()
    return user


def start_session(db: Session, user: User, days: int) -> str:
    token = new_session_token()
    now = utcnow()
    db.execute(delete(UserSession).where(UserSession.user_id == user.id, UserSession.expires_at <= now))
    db.add(UserSession(user_id=user.id, token_hash=hash_token(token), expires_at=now + timedelta(days=days)))
    db.commit()
    return token


def end_session(db: Session, token: str | None) -> None:
    if token:
        db.execute(delete(UserSession).where(UserSession.token_hash == hash_token(token)))
        db.commit()
