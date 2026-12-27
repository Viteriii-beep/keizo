"""Dependencias de FastAPI: base de datos y usuario actual."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db, utcnow
from .models import User, UserSession
from .security import hash_token
from .web import SESSION_COOKIE


class LoginRequiredError(Exception):
    """Se lanza cuando una página necesita sesión; se convierte en redirección a /entrar."""

    def __init__(self, next_path: str) -> None:
        super().__init__(next_path)
        self.next_path = next_path


DbSession = Annotated[Session, Depends(get_db)]


def get_current_user(request: Request, db: DbSession) -> User | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token or len(token) > 128:
        return None
    session = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if session is None or session.expires_at <= utcnow():
        return None
    return db.get(User, session.user_id)


CurrentUser = Annotated[User | None, Depends(get_current_user)]


def require_user(request: Request, user: CurrentUser) -> User:
    if user is None:
        raise LoginRequiredError(request.url.path)
    return user


RequiredUser = Annotated[User, Depends(require_user)]
