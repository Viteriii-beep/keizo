"""Datos que envía el agente y lo que se muestra en el panel de cada sitio."""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import AttackEvent, Site
from .sites import agent_online

MAX_EVENTS_PER_REPORT = 500
_FUTURE_TOLERANCE = timedelta(minutes=5)
_PAST_TOLERANCE = timedelta(days=7)


# ------------------------------------------------- Formato del reporte (API)
class AgentInfo(BaseModel):
    version: str = Field(max_length=20)
    mode: Literal["block", "monitor"] = "block"
    hostname: str = Field(default="", max_length=255)
    runtime: str = Field(default="", max_length=60)


class AgentStats(BaseModel):
    inspected: int = Field(default=0, ge=0, le=10**10)
    blocked: int = Field(default=0, ge=0, le=10**10)
    monitored: int = Field(default=0, ge=0, le=10**10)


class AgentEventIn(BaseModel):
    id: str = Field(min_length=8, max_length=32, pattern=r"^[A-Za-z0-9_-]+$")
    timestamp: float = Field(ge=0, le=4_102_444_800)  # hasta el año 2100
    action: Literal["block", "monitor"]
    status: int = Field(ge=100, le=599)
    client_ip: str = Field(max_length=64)
    method: str = Field(max_length=16)
    path: str = Field(max_length=4096)
    score: int = Field(ge=0, le=10_000)
    categories: list[str] = Field(default_factory=list, max_length=20)
    rules: list[str] = Field(default_factory=list, max_length=40)
    snippet: str = Field(default="", max_length=1000)
    user_agent: str = Field(default="", max_length=1000)


class AgentReport(BaseModel):
    agent: AgentInfo
    stats: AgentStats = Field(default_factory=AgentStats)
    events: list[AgentEventIn] = Field(default_factory=list, max_length=MAX_EVENTS_PER_REPORT)
    # Versión de la lista de la red Keizo que ya tiene el agente (para no reenviarla).
    blocklist_version: str | None = Field(default=None, max_length=64)


# ------------------------------------------------------------------ Ingesta
def _occurred_at(timestamp: float, now: datetime) -> datetime:
    moment = datetime.fromtimestamp(timestamp, UTC).replace(tzinfo=None)
    if moment > now + _FUTURE_TOLERANCE or moment < now - _PAST_TOLERANCE:
        return now  # reloj del servidor del cliente desfasado
    return moment


def ingest_report(db: Session, site: Site, report: AgentReport, now: datetime) -> int:
    """Guarda los eventos nuevos (ignora reenvíos duplicados) y actualiza el estado del agente."""
    uids = [event.id for event in report.events]
    seen: set[str] = set()
    if uids:
        seen = set(
            db.scalars(select(AttackEvent.event_uid).where(AttackEvent.site_id == site.id, AttackEvent.event_uid.in_(uids)))
        )
    accepted = 0
    for event in report.events:
        if event.id in seen:
            continue
        seen.add(event.id)
        db.add(
            AttackEvent(
                site_id=site.id,
                event_uid=event.id,
                occurred_at=_occurred_at(event.timestamp, now),
                received_at=now,
                action=event.action,
                status=event.status,
                client_ip=event.client_ip[:45],
                method=event.method.upper()[:16],
                path=event.path[:512],
                score=event.score,
                categories=",".join(c[:24] for c in event.categories)[:200],
                rules=",".join(r[:40] for r in event.rules)[:400],
                snippet=event.snippet[:300],
                user_agent=event.user_agent[:300],
            )
        )
        accepted += 1
    site.agent_version = report.agent.version
    site.agent_mode = report.agent.mode
    site.agent_last_seen_at = now
    site.requests_inspected = (site.requests_inspected or 0) + report.stats.inspected
    db.commit()
    return accepted


# --------------------------------------------------------- Panel del sitio
def blocked_count(db: Session, site: Site, since: datetime | None = None) -> int:
    stmt = select(func.count()).select_from(AttackEvent).where(AttackEvent.site_id == site.id)
    if since is not None:
        stmt = stmt.where(AttackEvent.occurred_at >= since)
    return int(db.scalar(stmt) or 0)


def site_dashboard(db: Session, site: Site, now: datetime, history_days: int = 90) -> dict[str, Any]:
    """Datos del panel. El detalle de ataques se limita al historial que incluye el plan."""
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    history_start = now - timedelta(days=history_days)
    month_ago = max(now - timedelta(days=30), history_start)
    week_ago = max(now - timedelta(days=7), history_start)

    categories: Counter[str] = Counter()
    for raw in db.scalars(
        select(AttackEvent.categories).where(AttackEvent.site_id == site.id, AttackEvent.occurred_at >= month_ago).limit(50_000)
    ):
        categories.update(c for c in raw.split(",") if c)
    top_category = max(categories.values(), default=1)

    start = today - timedelta(days=13)
    rows = db.execute(
        select(func.date(AttackEvent.occurred_at), func.count())
        .where(AttackEvent.site_id == site.id, AttackEvent.occurred_at >= max(start, history_start))
        .group_by(func.date(AttackEvent.occurred_at))
    ).all()
    per_day: dict[str, int] = {str(day)[:10]: int(count) for day, count in rows}
    daily: list[dict[str, Any]] = [
        {
            "label": (start + timedelta(days=i)).strftime("%d/%m"),
            "value": per_day.get((start + timedelta(days=i)).date().isoformat(), 0),
        }
        for i in range(14)
    ]

    top_ips = db.execute(
        select(AttackEvent.client_ip, func.count().label("total"), func.max(AttackEvent.occurred_at))
        .where(AttackEvent.site_id == site.id, AttackEvent.occurred_at >= week_ago)
        .group_by(AttackEvent.client_ip)
        .order_by(func.count().desc())
        .limit(6)
    ).all()

    recent = db.scalars(
        select(AttackEvent)
        .where(AttackEvent.site_id == site.id, AttackEvent.occurred_at >= history_start)
        .order_by(AttackEvent.occurred_at.desc())
        .limit(25)
    ).all()

    return {
        "online": agent_online(site, now),
        "blocked_today": blocked_count(db, site, today),
        "blocked_week": blocked_count(db, site, week_ago),
        "blocked_total": blocked_count(db, site),
        "inspected": site.requests_inspected or 0,
        "categories": [
            {"key": key, "count": count, "pct": round(count * 100 / top_category, 1)} for key, count in categories.most_common(8)
        ],
        "daily": daily,
        "daily_max": max([1] + [d["value"] for d in daily]),
        "top_ips": [{"ip": ip, "count": total, "last": last} for ip, total, last in top_ips],
        "recent": recent,
        "history_days": history_days,
    }


# ---------------------------------------------------------- Exportación
_CSV_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: object) -> str:
    """Evita la inyección de fórmulas al abrir el archivo en Excel o Google Sheets."""
    text = str(value)
    return "'" + text if text.startswith(_CSV_FORMULA_START) else text


def attacks_csv(db: Session, site: Site, now: datetime, history_days: int) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["fecha_utc", "accion", "categorias", "ip", "metodo", "ruta", "puntaje", "reglas", "evidencia", "navegador"])
    events = db.scalars(
        select(AttackEvent)
        .where(AttackEvent.site_id == site.id, AttackEvent.occurred_at >= now - timedelta(days=history_days))
        .order_by(AttackEvent.occurred_at.desc())
        .limit(100_000)
    )
    for e in events:
        row = (
            e.occurred_at.isoformat(sep=" "),
            e.action,
            e.categories,
            e.client_ip,
            e.method,
            e.path,
            e.score,
            e.rules,
            e.snippet,
            e.user_agent,
        )
        writer.writerow([_csv_safe(value) for value in row])
    return buffer.getvalue()


# ------------------------------------------------------------------ Sello
def badge_svg(*, active: bool, blocked: int, watched: bool = False) -> str:
    """Sello 'Protegido por Keizo' para mostrar en la web del cliente.

    active: el agente está bloqueando ataques. watched: sin agente, pero la vigilancia 24/7
    confirma que la web está en línea (por ejemplo, tiendas en Shopify o Wix)."""
    count = f"{blocked:,}".replace(",", ".")
    if active:
        right, right_color = f"Protegido · {count} ataques bloqueados", "#34C759"
    elif watched:
        right, right_color = "Vigilado 24/7", "#0A84FF"
    else:
        right, right_color = "Protección inactiva", "#8E8E93"
    left_width = 74
    right_width = 14 + int(len(right) * 6.6)
    width = left_width + right_width
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="28" role="img" aria-label="Keizo: {right}">'
        f"<title>Keizo: {right}</title>"
        f'<rect width="{width}" height="28" rx="8" fill="#1C1C1E"/>'
        f'<rect x="{left_width}" width="{right_width}" height="28" rx="8" fill="{right_color}"/>'
        f'<rect x="{left_width}" width="10" height="28" fill="{right_color}"/>'
        f'<path d="M16 7l6 2.2v4.3c0 3.7-2.6 6-6 6.8-3.4-.8-6-3.1-6-6.8V9.2z" fill="none" stroke="#fff" stroke-width="1.6" stroke-linejoin="round"/>'
        f'<path d="M13.4 13.6l1.8 1.8 3.4-3.4" fill="none" stroke="#fff" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>'
        f'<text x="29" y="18.5" fill="#fff" font-family="-apple-system,Segoe UI,Roboto,sans-serif" font-size="12.5" font-weight="600">Keizo</text>'
        f'<text x="{left_width + 8}" y="18.5" fill="#fff" font-family="-apple-system,Segoe UI,Roboto,sans-serif" font-size="12" font-weight="500">{right}</text>'
        f"</svg>"
    )
