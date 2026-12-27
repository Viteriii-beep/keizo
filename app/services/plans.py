"""Planes, prueba gratis y privilegios. Todo lo que un plan promete se hace cumplir en el servidor."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import utcnow
from ..models import User

TRIAL_DAYS = 3


@dataclass(frozen=True, slots=True)
class Plan:
    key: str
    name: str
    price_cents: int
    max_sites: int
    history_days: int
    csv_export: bool


FREE = Plan(key="free", name="Gratis", price_cents=0, max_sites=1, history_days=3, csv_export=False)
PRO = Plan(key="pro", name="Pro", price_cents=settings.pro_price_cents, max_sites=10, history_days=90, csv_export=True)


def has_paid_pro(user: User | None, now: datetime | None = None) -> bool:
    """Pro pagado (no cuenta la prueba)."""
    return bool(user and user.pro_until and user.pro_until > (now or utcnow()))


def in_trial(user: User | None, now: datetime | None = None) -> bool:
    now = now or utcnow()
    return bool(user and not has_paid_pro(user, now) and user.trial_until and user.trial_until > now)


def is_pro(user: User | None, now: datetime | None = None) -> bool:
    """Tiene los privilegios de Pro: por pago o por prueba gratis."""
    return has_paid_pro(user, now) or in_trial(user, now)


def plan_for(user: User | None, now: datetime | None = None) -> Plan:
    return PRO if is_pro(user, now) else FREE


def trial_days_left(user: User | None, now: datetime | None = None) -> int:
    now = now or utcnow()
    if not in_trial(user, now) or user is None or user.trial_until is None:
        return 0
    return max(1, math.ceil((user.trial_until - now).total_seconds() / 86400))


def plan_state(user: User | None) -> dict[str, Any]:
    """Resumen para la interfaz: pagado, en prueba (y cuántos días quedan) o gratis."""
    now = utcnow()
    return {
        "paid": has_paid_pro(user, now),
        "trial": in_trial(user, now),
        "days_left": trial_days_left(user, now),
        "plan": plan_for(user, now),
        "price": price_label(PRO.price_cents),
    }


def take_trial_notice(db: Session, user: User) -> bool:
    """True solo la primera vez que el usuario ve su panel durante la prueba: el aviso aparece al
    principio y después no vuelve a salir, para que use Keizo tranquilo."""
    if not in_trial(user) or user.trial_notice_seen_at is not None:
        return False
    user.trial_notice_seen_at = utcnow()
    db.commit()
    return True


def start_trial(user: User, now: datetime | None = None) -> None:
    user.trial_until = (now or utcnow()) + timedelta(days=TRIAL_DAYS)


def backfill_trials(db: Session) -> int:
    """Da la prueba de 3 días (contada desde su registro) a las cuentas creadas antes de que existiera."""
    users = list(db.scalars(select(User).where(User.trial_until.is_(None))))
    for user in users:
        user.trial_until = (user.created_at or utcnow()) + timedelta(days=TRIAL_DAYS)
    if users:
        db.commit()
    return len(users)


def price_label(cents: int) -> str:
    """500 → '5', 950 → '9,50' (formato en español)."""
    whole, fraction = divmod(cents, 100)
    return f"{whole}" if fraction == 0 else f"{whole},{fraction:02d}"
