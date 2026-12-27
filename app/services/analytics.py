"""Registro de uso real: páginas vistas y acciones importantes."""

from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import Event, PageView


def track(db: Session, name: str, visitor_id: str, *, domain: str | None = None, internal: bool = False) -> None:
    db.add(Event(name=name, visitor_id=visitor_id, domain=domain, internal=internal))
    db.commit()


def record_page_view(db: Session, path: str, visitor_id: str) -> None:
    db.add(PageView(path=path[:200], visitor_id=visitor_id))
    db.commit()
