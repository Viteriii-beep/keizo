"""Métricas del negocio, solo con personas reales.

- Las visitas solo cuentan si el navegador ejecutó JavaScript y lo confirmó (los robots no lo hacen).
- Se excluyen clientes automáticos (curl, bots, pruebas) y las visitas del propio administrador.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import utcnow
from ..models import AttackEvent, Event, PageView, Payment, Scan, Site, User

FUNNEL_STEPS = (
    ("scan", "Analizaron una web"),
    ("signup", "Crearon su cuenta"),
    ("site_added", "Agregaron su sitio"),
    ("site_verified", "Verificaron su sitio"),
    ("agent_connected", "Conectaron el agente"),
    ("upgraded", "Pagaron el plan Pro"),
)


def _day(value: Any) -> str:
    return str(value)[:10]


def dashboard(db: Session, now: datetime | None = None, base: datetime | None = None) -> dict[str, Any]:
    """Las cifras del panel. Con `base`, solo cuenta lo ocurrido desde ese momento (el historial no se borra)."""
    now = now or utcnow()
    origin = base or datetime(2000, 1, 1)
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    today = max(midnight, origin)
    week_ago = max(now - timedelta(days=7), origin)
    month_ago = max(now - timedelta(days=30), origin)
    real_money = Payment.refunded_at.is_(None) & Payment.provider.not_like("%\\_sandbox", escape="\\")

    # Desde la base, un suscriptor cuenta si pagó después de ella (aunque su cuenta sea anterior).
    paid_since = [User.id.in_(select(Payment.user_id).where(real_money, Payment.created_at >= base))] if base else []

    def number(stmt: Any) -> int:
        return int(db.scalar(stmt) or 0)

    def visitors(since: datetime = origin) -> int:
        return number(select(func.count(func.distinct(PageView.visitor_id))).where(PageView.created_at >= since))

    def scans(since: datetime = origin, kind: str | None = None) -> int:
        stmt = select(func.count()).select_from(Scan).where(Scan.internal.is_(False), Scan.created_at >= since)
        if kind:
            stmt = stmt.where(Scan.kind == kind)
        return number(stmt)

    def people(event: str, since: datetime) -> int:
        return number(
            select(func.count(func.distinct(Event.visitor_id))).where(
                Event.name == event, Event.internal.is_(False), Event.created_at >= since
            )
        )

    avg_score = db.scalar(select(func.avg(Scan.score)).where(Scan.internal.is_(False), Scan.created_at >= origin))
    cards = {
        "visitors_today": visitors(today),
        "visitors_week": visitors(week_ago),
        "visitors_total": visitors(),
        "scans_today": scans(today),
        "scans_week": scans(week_ago),
        "scans_total": scans(),
        "deep_total": scans(kind="deep"),
        "users_total": number(select(func.count()).select_from(User).where(User.created_at >= origin)),
        "sites_total": number(select(func.count()).select_from(Site).where(Site.created_at >= origin)),
        "sites_verified": number(select(func.count()).select_from(Site).where(Site.verified_at >= origin)),
        "sites_protected": number(
            select(func.count())
            .select_from(Site)
            .where(Site.agent_last_seen_at >= now - timedelta(hours=24), Site.created_at >= origin)
        ),
        "attacks_total": number(select(func.count()).select_from(AttackEvent).where(AttackEvent.occurred_at >= origin)),
        "avg_score": round(avg_score) if avg_score is not None else None,
        "pro_users": number(select(func.count()).select_from(User).where(User.pro_until > now, *paid_since)),
        "trial_users": number(
            select(func.count())
            .select_from(User)
            .where(User.trial_until > now, (User.pro_until.is_(None)) | (User.pro_until <= now), User.created_at >= origin)
        ),
        # Solo dinero real: sin cobros reembolsados o revertidos ni pagos del modo de pruebas.
        "revenue_month_cents": number(
            select(func.sum(Payment.amount_in_cents)).where(real_money, Payment.created_at >= month_ago)
        ),
        "revenue_total_cents": number(select(func.sum(Payment.amount_in_cents)).where(real_money, Payment.created_at >= origin)),
        "payments_total": number(select(func.count()).select_from(Payment).where(real_money, Payment.created_at >= origin)),
    }

    steps = [("Visitaron la página", visitors(month_ago))]
    steps += [(label, people(name, month_ago)) for name, label in FUNNEL_STEPS]
    top = max(value for _, value in steps) or 1
    funnel = [{"label": label, "value": value, "pct": round(value * 100 / top, 1)} for label, value in steps]

    start = midnight - timedelta(days=13)
    counted = max(start, origin)
    visitor_rows = db.execute(
        select(func.date(PageView.created_at), func.count(func.distinct(PageView.visitor_id)))
        .where(PageView.created_at >= counted)
        .group_by(func.date(PageView.created_at))
    ).all()
    scan_rows = db.execute(
        select(func.date(Scan.created_at), func.count())
        .where(Scan.created_at >= counted, Scan.internal.is_(False))
        .group_by(func.date(Scan.created_at))
    ).all()
    visitors_by_day = {_day(day): count for day, count in visitor_rows}
    scans_by_day = {_day(day): count for day, count in scan_rows}
    daily = []
    for offset in range(14):
        day = start + timedelta(days=offset)
        key = day.date().isoformat()
        daily.append({"label": day.strftime("%d/%m"), "visitors": visitors_by_day.get(key, 0), "scans": scans_by_day.get(key, 0)})

    problems: Counter[str] = Counter()
    titles: dict[str, str] = {}
    real_scans = (Scan.internal.is_(False), Scan.created_at >= origin)
    for raw in db.scalars(select(Scan.result_json).where(*real_scans).order_by(Scan.created_at.desc()).limit(500)):
        for finding in json.loads(raw).get("findings", []):
            problems[finding["id"]] += 1
            titles.setdefault(finding["id"], finding["title"])

    recent = db.scalars(select(Scan).where(*real_scans).order_by(Scan.created_at.desc()).limit(15)).all()

    return {
        "cards": cards,
        "funnel": funnel,
        "daily": daily,
        "daily_max": max([1] + [max(d["visitors"], d["scans"]) for d in daily]),
        "top_problems": [{"title": titles[key], "count": count} for key, count in problems.most_common(6)],
        "recent": recent,
        "generated_at": now,
        "since": base,
    }
