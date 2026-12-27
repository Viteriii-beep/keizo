"""API que usa el agente instalado en los sitios de los clientes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, status

from ..db import utcnow
from ..deps import DbSession
from ..models import Site
from ..services import analytics, network, sites, whatsapp
from ..services.protection import AgentReport, ingest_report
from ..web import limiter

router = APIRouter(prefix="/api/v1/agent", tags=["agent"])


def _authenticate(db: DbSession, authorization: str | None, x_kaizo_key: str | None) -> Site:
    key = x_kaizo_key or ""
    if authorization and authorization.lower().startswith("bearer "):
        key = authorization[7:].strip()
    site = sites.site_for_api_key(db, key)
    if site is None or site.verified_at is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Clave del agente inválida",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return site


@router.post("/report", status_code=status.HTTP_202_ACCEPTED)
def report(
    payload: AgentReport,
    db: DbSession,
    background: BackgroundTasks,
    authorization: Annotated[str | None, Header()] = None,
    x_kaizo_key: Annotated[str | None, Header()] = None,
) -> dict[str, object]:
    site = _authenticate(db, authorization, x_kaizo_key)
    if not limiter.allow(f"ingest:{site.id}", limit=240, window_seconds=60):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Demasiados reportes")
    first_contact = site.agent_last_seen_at is None
    now = utcnow()
    accepted = ingest_report(db, site, payload, now)
    if first_contact:
        analytics.track(db, "agent_connected", f"user-{site.user_id}", domain=site.domain)
    if accepted:  # ataques nuevos: aviso por WhatsApp en segundo plano (el agente no espera)
        background.add_task(whatsapp.process_site, site.id)
    # Red Keizo: los atacantes que golpearon otras webs protegidas, para frenarlos aquí también.
    return {"accepted": accepted, "blocklist": network.for_agent(db, now, payload.blocklist_version)}


@router.get("/ping")
def ping(
    db: DbSession,
    authorization: Annotated[str | None, Header()] = None,
    x_kaizo_key: Annotated[str | None, Header()] = None,
) -> dict[str, object]:
    site = _authenticate(db, authorization, x_kaizo_key)
    return {"ok": True, "site": site.domain}
