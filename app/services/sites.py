"""Sitios protegidos: alta, verificación de dueño y clave del agente."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..db import utcnow
from ..models import AttackEvent, Site, SiteCheck, User, WhatsAppMessage
from ..scanner.net import TargetError, normalize_domain
from ..security import hash_token, new_api_key
from . import monitor
from .plans import FREE, PRO, plan_for
from .verification import new_token, verify_any

AGENT_ONLINE_WINDOW = timedelta(minutes=3)


class SiteError(ValueError):
    """Error con un mensaje listo para mostrar al usuario."""


def list_sites(db: Session, user: User) -> list[Site]:
    return list(db.scalars(select(Site).where(Site.user_id == user.id).order_by(Site.created_at)))


def add_site(
    db: Session,
    user: User,
    raw_link: str,
    *,
    probe: Callable[[str], monitor.CheckResult] | None = None,
) -> Site:
    """Conecta una web a partir de su link. Con `probe`, la visita al instante: confirma que existe,
    detecta su plataforma y deja hecha la primera revisión de la vigilancia 24/7."""
    try:
        domain = normalize_domain(raw_link)
    except TargetError as exc:
        raise SiteError(str(exc)) from exc
    existing = db.scalar(select(Site).where(Site.user_id == user.id, Site.domain == domain))
    if existing is not None:
        return existing
    limit = plan_for(user).max_sites
    if len(list_sites(db, user)) >= limit:
        if limit == FREE.max_sites:
            raise SiteError(f"El plan Gratis incluye {FREE.max_sites} sitio. Pásate a Pro para proteger hasta {PRO.max_sites}.")
        raise SiteError(f"Tu plan incluye hasta {limit} sitios.")
    first_check = None
    if probe is not None:
        try:
            first_check = probe(domain)
        except TargetError as exc:  # el dominio no existe (casi siempre, un error al escribirlo)
            raise SiteError(str(exc)) from exc
    site = Site(user_id=user.id, domain=domain, verification_token=new_token())
    db.add(site)
    db.flush()
    if first_check is not None:
        monitor.record(db, site, first_check, utcnow())
    db.commit()
    monitor.watcher.refresh()
    return site


def get_user_site(db: Session, user: User, site_id: int) -> Site | None:
    site = db.get(Site, site_id)
    return site if site is not None and site.user_id == user.id else None


def delete_site(db: Session, site: Site) -> None:
    """Elimina la web y todo lo suyo (revisiones, ataques y avisos). No se puede recuperar.
    Se borra tabla por tabla porque SQLite no aplica los borrados en cascada."""
    for model in (SiteCheck, AttackEvent, WhatsAppMessage):
        db.execute(delete(model).where(model.site_id == site.id))
    db.execute(delete(Site).where(Site.id == site.id))
    db.commit()
    monitor.watcher.refresh()


def verify_site(db: Session, site: Site, *, allow_private: bool) -> bool:
    """Prueba la etiqueta, el archivo y el DNS a la vez; basta con que una funcione."""
    method = verify_any(site.domain, site.verification_token, allow_private=allow_private)
    if method is None:
        return False
    site.verified_at = utcnow()
    site.verification_method = method
    db.commit()
    return True


def issue_api_key(db: Session, site: Site) -> str:
    """Crea (o reemplaza) la clave del agente. La clave completa solo se muestra una vez."""
    if site.verified_at is None:
        raise SiteError("Primero verifica que el sitio es tuyo.")
    key, key_hash, prefix = new_api_key()
    site.api_key_hash = key_hash
    site.api_key_prefix = prefix
    db.commit()
    return key


def site_for_api_key(db: Session, key: str) -> Site | None:
    if not key or len(key) > 128:
        return None
    return db.scalar(select(Site).where(Site.api_key_hash == hash_token(key)))


def agent_online(site: Site, now: datetime | None = None) -> bool:
    if site.agent_last_seen_at is None:
        return False
    return site.agent_last_seen_at >= (now or utcnow()) - AGENT_ONLINE_WINDOW
