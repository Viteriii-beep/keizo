"""Red Keizo: inteligencia compartida entre todas las webs protegidas.

Si una IP ataca (con un ataque claro, ya bloqueado) webs de al menos dos dueños distintos,
entra en la lista que reciben todos los agentes junto con la respuesta a sus reportes:
así un bot o una IA atacante queda frenada en toda la red antes de llegar a las demás webs.

Cuidados:
- Solo cuentan bloqueos con puntaje de ataque claro (>= 5) y por firmas reales: nunca los
  bloqueos por exceso de peticiones, por IP ya bloqueada ni por la propia red (no se
  retroalimenta) ni la opción de robots de IA.
- Hacen falta dueños distintos: una sola cuenta no puede meter IPs ajenas en la lista.
- Solo IPs públicas, y la lista caduca sola en 24 h sin nuevos ataques.
- A los agentes nunca se les dice qué web fue atacada: solo la IP.
"""

from __future__ import annotations

import hashlib
import ipaddress
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from ..models import AttackEvent, Site

WINDOW = timedelta(hours=24)
MIN_OWNERS = 2
MIN_SCORE = 5
MAX_IPS = 5000
TTL_SECONDS = 3600  # el agente la descarta si el panel deja de confirmarla
# Primera categoría del evento que NO cuenta para la red.
IGNORED_CATEGORIES = ("ratelimit", "banned", "network", "protocol", "aicrawler", "adaptive")
CACHE_SECONDS = 10.0


@dataclass(frozen=True, slots=True)
class Blocklist:
    version: str
    ips: tuple[str, ...]


_cache: tuple[float, Blocklist] | None = None
_lock = threading.Lock()


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%", 1)[0]).is_global
    except ValueError:
        return False


def build(db: Session, now: datetime) -> Blocklist:
    query = (
        select(AttackEvent.client_ip)
        .join(Site, Site.id == AttackEvent.site_id)
        .where(
            AttackEvent.occurred_at >= now - WINDOW,
            AttackEvent.action == "block",
            AttackEvent.score >= MIN_SCORE,
            *(AttackEvent.categories.notlike(f"{category}%") for category in IGNORED_CATEGORIES),
        )
        .group_by(AttackEvent.client_ip)
        .having(func.count(distinct(Site.user_id)) >= MIN_OWNERS)
        .order_by(func.max(AttackEvent.occurred_at).desc())
        .limit(MAX_IPS)
    )
    ips = tuple(sorted(ip for ip in db.scalars(query) if _is_public(ip)))
    version = hashlib.sha256("\n".join(ips).encode()).hexdigest()[:16] if ips else "vacia"
    return Blocklist(version, ips)


def blocklist(db: Session, now: datetime) -> Blocklist:
    """La lista vigente. Se recalcula como mucho cada pocos segundos aunque reporten miles de agentes."""
    global _cache
    with _lock:
        if _cache is not None and time.monotonic() - _cache[0] < CACHE_SECONDS:
            return _cache[1]
    fresh = build(db, now)
    with _lock:
        _cache = (time.monotonic(), fresh)
    return fresh


def for_agent(db: Session, now: datetime, known_version: str | None) -> dict[str, object]:
    """Lo que viaja en la respuesta al agente: la lista solo si cambió desde la que ya tiene."""
    current = blocklist(db, now)
    answer: dict[str, object] = {"version": current.version, "ttl": TTL_SECONDS}
    if known_version != current.version:
        answer["ips"] = list(current.ips)
    return answer
