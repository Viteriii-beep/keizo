"""Centro en vivo: lo que pasa en una web ahora mismo, solo con datos reales.

La página recibe una foto inicial (snapshot) y luego consulta cada 2 s lo nuevo desde su cursor:
los ataques que reportó el agente y las revisiones de la vigilancia 24/7. Nada se inventa ni se simula.

Además arma los "combates": los ataques recientes agrupados por atacante (IP), con lo que hizo Keizo
en cada paso (detectar, bloquear, expulsar su IP). Cada paso se marca solo cuando hay un evento real
que lo prueba; que el atacante "se retiró" lo decide el navegador al pasar RETREAT_SECONDS sin intentos.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timedelta
from itertools import pairwise
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..labels import ATTACK_CATEGORIES, ATTACK_PLAYBOOK, ATTACK_PLAYBOOK_DEFAULT, ATTACK_SEVERITY, SEVERITY_LABELS
from ..models import AttackEvent, Site, SiteCheck, WhatsAppMessage
from . import monitor, sites
from .protection import blocked_count

FEED_SIZE = 14  # filas del registro en vivo
BATCH = 25  # máximo de eventos nuevos por consulta (en una avalancha se muestran los últimos)
RING_SIZE = 300  # marcas que dejan en el domo los ataques de las últimas 24 h

# Combates (un atacante = una IP; su combate termina cuando deja de intentar).
RETREAT_SECONDS = 75  # sin intentos durante este tiempo, el atacante se dio por vencido
ENGAGE_SHOW = timedelta(seconds=RETREAT_SECONDS + 40)  # se envían los combates en curso y los recién ganados
ENGAGE_LOOKBACK = timedelta(minutes=30)  # para contar completo un ataque largo
ENGAGE_ROWS = 5000
MAX_ENGAGEMENTS = 5
_BAN_RULE = re.compile(r"^ip-ban-(\d{1,7})s$")  # la marca que pone el agente al expulsar una IP
_TACTICS = frozenset({"banned", "adaptive"})  # cuentan cómo se defendió Keizo, no qué tipo de ataque es
_STATUS_TEXT = {403: "acceso denegado (403)", 429: "frenado por exceso (429)"}
_REJECTED = "todo lo que mande se rechaza al instante."


def iso(moment: datetime | None) -> str | None:
    """Fechas en UTC (se guardan sin zona) en formato que entiende el navegador."""
    return moment.isoformat(timespec="seconds") + "Z" if moment else None


def ip_angle(ip: str) -> int:
    """Dirección (0-359°) desde la que llega cada IP a la escena en vivo: siempre la misma para la misma IP."""
    return int.from_bytes(hashlib.sha256(ip.encode()).digest()[:2], "big") % 360


def _attack(event: AttackEvent, now: datetime) -> dict[str, Any]:
    first = event.categories.split(",")[0] if event.categories else ""
    return {
        "kind": "attack",
        "id": event.id,
        "at": iso(event.occurred_at),
        "ago": monitor.ago(event.occurred_at, now),
        "blocked": event.action == "block",
        "label": ATTACK_CATEGORIES.get(first, "Ataque"),
        "ip": event.client_ip,
        "path": f"{event.method} {event.path[:80]}",
        "angle": ip_angle(event.client_ip),
    }


def _check(check: SiteCheck, now: datetime) -> dict[str, Any]:
    return {
        "kind": "check",
        "id": check.id,
        "at": iso(check.checked_at),
        "ago": monitor.ago(check.checked_at, now),
        "ok": check.ok,
        "status": check.status,
        "ms": check.response_ms,
        "error": check.error or "",
    }


def stats(db: Session, site: Site, now: datetime) -> dict[str, Any]:
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    uptime = monitor.uptime_ratio(db, site.id, now)
    down = site.monitor_status == "down"
    agent = "online" if sites.agent_online(site, now) else ("offline" if site.agent_last_seen_at else "none")
    checks_today = db.scalar(
        select(func.count()).select_from(SiteCheck).where(SiteCheck.site_id == site.id, SiteCheck.checked_at >= today)
    )
    return {
        "blocked_today": blocked_count(db, site, today),
        "inspected": int(site.requests_inspected or 0),
        "checks_today": int(checks_today or 0),
        "response_ms": site.monitor_response_ms,
        "status": "down" if down else ("up" if site.monitor_status == "up" else "unknown"),
        "uptime": round(uptime, 2) if uptime is not None else None,
        "uptime_label": monitor.pct_label(uptime),
        "calm_since": iso(monitor.calm_since(db, site)),
        "down_since": iso(site.monitor_down_since) if down else None,
        "agent": agent,
    }


def _attacks(db: Session, site: Site, after: int, since: datetime, limit: int) -> list[AttackEvent]:
    """Ataques nuevos desde el cursor, sin pasar del historial que incluye el plan."""
    query = (
        select(AttackEvent)
        .where(AttackEvent.site_id == site.id, AttackEvent.id > after, AttackEvent.occurred_at >= since)
        .order_by(AttackEvent.id.desc())
        .limit(limit)
    )
    return list(db.scalars(query))


def _checks(db: Session, site: Site, after: int, limit: int) -> list[SiteCheck]:
    query = select(SiteCheck).where(SiteCheck.site_id == site.id, SiteCheck.id > after).order_by(SiteCheck.id.desc()).limit(limit)
    return list(db.scalars(query))


# --------------------------------------------------------------- Combates
def _plural(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}".replace(",", ".")


def _join(words: Sequence[str]) -> str:
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " y " + words[-1]


def _step(state: str, title: str, text: str) -> dict[str, str]:
    """Un paso de la defensa: done (probado por un evento real), pending, warn, off."""
    return {"state": state, "title": title, "text": text}


def _ban_length(seconds: int) -> str:
    if seconds < 3600:
        return f"{max(1, round(seconds / 60))} min"
    return f"{round(seconds / 3600)} h"


def _engagement(ip: str, segment: Sequence[Any], now: datetime) -> dict[str, Any]:
    """Un combate contra un atacante: segment son sus eventos seguidos, del más antiguo al más nuevo."""
    kinds: Counter[str] = Counter()
    tactics: Counter[str] = Counter()
    statuses: Counter[int] = Counter()
    blocked = 0
    ban_seconds = 0
    for row in segment:
        categories = [c for c in row.categories.split(",") if c]
        kinds.update(c for c in categories if c not in _TACTICS)
        tactics.update(c for c in categories if c in _TACTICS)
        if row.action == "block":
            blocked += 1
            statuses[row.status] += 1
        for rule in row.rules.split(","):
            found = _BAN_RULE.match(rule)
            if found:
                ban_seconds = max(ban_seconds, int(found.group(1)))
    cat = (kinds or tactics or Counter(["unknown"])).most_common(1)[0][0]
    what, how = ATTACK_PLAYBOOK.get(cat, ATTACK_PLAYBOOK_DEFAULT)
    severity = ATTACK_SEVERITY.get(cat, "medium")
    others = [ATTACK_CATEGORIES.get(c, c) for c, _ in kinds.most_common() if c != cat][:3]
    count = len(segment)
    latest = segment[-1]

    detect = "Reconocido en cuanto llegó"
    if others:
        detect += f" · también probó {_join(others)}"
    if blocked == 0:
        block = _step("warn", "Solo registrado", "Modo monitor: se registró pero no se bloqueó. Activa el bloqueo para frenarlo.")
    else:
        status = statuses.most_common(1)[0][0]
        done = _plural(blocked, "intento rechazado", "intentos rechazados")
        if blocked < count:
            done = f"{blocked:,} de {count:,} intentos rechazados".replace(",", ".")
        landed = "No llegó" if blocked == 1 else "Ninguno llegó"
        block = _step("done", "Bloqueado", f"{done} · {_STATUS_TEXT.get(status, f'código {status}')}. {landed} a tu web.")

    network = "network" in kinds
    banned = bool(ban_seconds) or "banned" in tactics or network
    expelled = "IP expulsada"
    if network:
        ban = _step("done", expelled, "Ya estaba en la lista negra de la red Keizo: tiene la puerta cerrada.")
    elif ban_seconds:
        ban = _step("done", expelled, f"Su IP quedó bloqueada {_ban_length(ban_seconds)}: {_REJECTED}")
    elif banned:
        ban = _step("done", expelled, f"Su IP está bloqueada: {_REJECTED}")
    elif blocked:
        ban = _step("pending", expelled, "Si insiste, Keizo expulsa su IP.")
    else:
        ban = _step("off", expelled, "En modo monitor no se expulsan IPs.")

    last = min(latest.occurred_at, now)
    return {
        "ip": ip,
        "angle": ip_angle(ip),
        "first_at": iso(min(segment[0].occurred_at, now)),
        "last_at": iso(last),
        "active": now - last < timedelta(seconds=RETREAT_SECONDS),
        "notified": None,  # "sent" o "test" si ya se avisó por WhatsApp (lo llena engagements)
        "count": count,
        "blocked": blocked,
        "mode": "block" if blocked else "monitor",
        "cat": cat,
        "label": ATTACK_CATEGORIES.get(cat, "Ataque"),
        "severity": severity,
        "severity_label": SEVERITY_LABELS.get(severity, ""),
        "what": what,
        "how": how,
        "path": f"{latest.method} {latest.path[:80]}",
        "ban": {"active": banned, "network": network, "length": _ban_length(ban_seconds) if ban_seconds else None},
        "steps": {"detect": _step("done", "Detectado", detect), "block": block, "ban": ban},
    }


def engagements(db: Session, site: Site, now: datetime) -> list[dict[str, Any]]:
    """Combates en curso o recién terminados: los ataques recientes agrupados por atacante (IP).

    Un combate son los intentos seguidos de una misma IP; si pasa RETREAT_SECONDS sin intentos,
    se dio por vencido y lo siguiente que haga cuenta como otro combate.
    """
    show_since = now - ENGAGE_SHOW
    recent = db.scalar(
        select(func.max(AttackEvent.occurred_at)).where(AttackEvent.site_id == site.id, AttackEvent.occurred_at >= show_since)
    )
    if recent is None:  # lo normal: nadie está atacando
        return []
    rows = db.execute(
        select(*_COLUMNS)
        .where(AttackEvent.site_id == site.id, AttackEvent.occurred_at >= now - ENGAGE_LOOKBACK)
        .order_by(AttackEvent.occurred_at.desc(), AttackEvent.id.desc())
        .limit(ENGAGE_ROWS)
    ).all()
    by_ip: dict[str, list[Any]] = {}
    for row in rows:  # del más nuevo al más antiguo
        by_ip.setdefault(row.client_ip, []).append(row)
    result = []
    firsts = []
    for ip, events in by_ip.items():
        if min(events[0].occurred_at, now) < show_since:
            continue
        segment = _latest_segment(events)
        result.append(_engagement(ip, segment, now))
        firsts.append(segment[0].occurred_at)
        if len(result) >= MAX_ENGAGEMENTS:
            break
    _mark_notified(db, site, result, firsts)
    return result


_COLUMNS = (
    AttackEvent.client_ip,
    AttackEvent.occurred_at,
    AttackEvent.action,
    AttackEvent.status,
    AttackEvent.categories,
    AttackEvent.rules,
    AttackEvent.method,
    AttackEvent.path,
)


def _latest_segment(events: Sequence[Any]) -> list[Any]:
    """Los intentos seguidos más recientes (events va del más nuevo al más antiguo); devuelve en orden."""
    gap = timedelta(seconds=RETREAT_SECONDS)
    segment = [events[0]]
    for newer, older in pairwise(events):
        if newer.occurred_at - older.occurred_at >= gap:
            break  # antes de esto hubo una pausa: era otro combate
        segment.append(older)
    segment.reverse()
    return segment


def _mark_notified(db: Session, site: Site, fights: list[dict[str, Any]], firsts: list[datetime]) -> None:
    """Marca los combates de los que ya se avisó por WhatsApp (para mostrarlo en la consola)."""
    if not fights:
        return
    rows = db.execute(
        select(WhatsAppMessage.client_ip, WhatsAppMessage.created_at, WhatsAppMessage.status).where(
            WhatsAppMessage.site_id == site.id,
            WhatsAppMessage.kind == "attack",
            WhatsAppMessage.status != "failed",
            WhatsAppMessage.client_ip.in_([f["ip"] for f in fights]),
            WhatsAppMessage.created_at >= min(firsts),
        )
    ).all()
    for fight, first in zip(fights, firsts, strict=True):
        fight["notified"] = next((status for ip, at, status in rows if ip == fight["ip"] and at >= first), None)


def last_whatsapp(db: Session, site: Site) -> dict[str, Any] | None:
    """El último aviso de WhatsApp de esta web (el panel lo muestra como un chat que se actualiza solo)."""
    message = db.scalar(
        select(WhatsAppMessage)
        .where(WhatsAppMessage.site_id == site.id, WhatsAppMessage.kind.in_(("attack", "clear")))
        .order_by(WhatsAppMessage.id.desc())
        .limit(1)
    )
    if message is None:
        return None
    return {
        "id": message.id,
        "kind": message.kind,
        "text": message.text,
        "status": message.status,
        "at": iso(message.created_at),
    }


def attacker_engagement(db: Session, site: Site, ip: str, since: datetime, now: datetime) -> dict[str, Any] | None:
    """El combate más reciente de una IP (para el aviso "Amenaza neutralizada"), con sus fechas exactas."""
    events = db.execute(
        select(*_COLUMNS)
        .where(AttackEvent.site_id == site.id, AttackEvent.client_ip == ip, AttackEvent.occurred_at >= since)
        .order_by(AttackEvent.occurred_at.desc(), AttackEvent.id.desc())
        .limit(ENGAGE_ROWS)
    ).all()
    if not events:
        return None
    segment = _latest_segment(events)
    fight = _engagement(ip, segment, now)
    fight["first_dt"] = min(segment[0].occurred_at, now)
    fight["last_dt"] = min(segment[-1].occurred_at, now)
    return fight


def snapshot(db: Session, site: Site, now: datetime, history_days: int) -> dict[str, Any]:
    """Todo lo necesario para dibujar el Centro en vivo al abrir la página."""
    attacks = _attacks(db, site, 0, now - timedelta(days=history_days), FEED_SIZE)
    checks = _checks(db, site, 0, FEED_SIZE)
    feed = [_attack(a, now) for a in attacks] + [_check(c, now) for c in checks]
    feed.sort(key=lambda item: (item["at"], item["id"]), reverse=True)
    ring = db.execute(
        select(AttackEvent.client_ip, AttackEvent.occurred_at)
        .where(AttackEvent.site_id == site.id, AttackEvent.occurred_at >= now - timedelta(hours=24))
        .order_by(AttackEvent.id.desc())
        .limit(RING_SIZE)
    ).all()
    return {
        "now": iso(now),
        "cursor": {
            "a": db.scalar(select(func.max(AttackEvent.id)).where(AttackEvent.site_id == site.id)) or 0,
            "c": db.scalar(select(func.max(SiteCheck.id)).where(SiteCheck.site_id == site.id)) or 0,
        },
        "stats": stats(db, site, now),
        "feed": feed[:FEED_SIZE],
        "ring": [{"a": ip_angle(ip), "s": max(0, int((now - at).total_seconds()))} for ip, at in ring],
        "engagements": engagements(db, site, now),
        "retreat_s": RETREAT_SECONDS,
        "whatsapp": last_whatsapp(db, site),
    }


def updates(db: Session, site: Site, after_attack: int, after_check: int, now: datetime, history_days: int) -> dict[str, Any]:
    """Lo nuevo desde el cursor del navegador, en orden de llegada."""
    attacks = _attacks(db, site, after_attack, now - timedelta(days=history_days), BATCH)
    checks = _checks(db, site, after_check, BATCH)
    events = [_attack(a, now) for a in attacks] + [_check(c, now) for c in checks]
    events.sort(key=lambda item: (item["at"], item["id"]))
    return {
        "now": iso(now),
        "cursor": {
            "a": max((a.id for a in attacks), default=after_attack),
            "c": max((c.id for c in checks), default=after_check),
        },
        "events": events,
        "stats": stats(db, site, now),
        "engagements": engagements(db, site, now),
        "whatsapp": last_whatsapp(db, site),
    }
