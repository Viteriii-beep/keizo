"""Ajustes del dueño, guardados desde /admin: desde cuándo cuentan las métricas y la etiqueta de Google."""

from __future__ import annotations

import re
from datetime import datetime

from sqlalchemy.orm import Session

from ..models import AppSetting

METRICS_SINCE = "metrics.since"
GOOGLE_CODE = "google.verification"
_CODE_RE = re.compile(r"[A-Za-z0-9_-]{20,100}")


def _get(db: Session, key: str) -> str:
    row = db.get(AppSetting, key)
    return (row.value or "") if row is not None else ""


def _put(db: Session, key: str, value: str) -> None:
    row = db.get(AppSetting, key)
    if row is None:
        db.add(AppSetting(key=key, value=value))
    else:
        row.value = value
    db.commit()


def metrics_since(db: Session) -> datetime | None:
    """El momento desde el que cuenta el panel, o None para contar todo el historial."""
    raw = _get(db, METRICS_SINCE)
    return datetime.fromisoformat(raw) if raw else None


def set_metrics_since(db: Session, since: datetime | None) -> None:
    """Pone el panel en 0 sin borrar nada: solo cambia desde cuándo se cuenta."""
    _put(db, METRICS_SINCE, since.isoformat() if since else "")


def google_code(db: Session) -> str:
    return _get(db, GOOGLE_CODE)


def save_google_code(db: Session, pasted: str) -> bool:
    """Acepta la etiqueta completa que da Search Console o solo su código."""
    found = re.search(r"""content=["']([^"']+)["']""", pasted)
    code = (found.group(1) if found else pasted).strip()
    if not _CODE_RE.fullmatch(code):
        return False
    _put(db, GOOGLE_CODE, code)
    return True
