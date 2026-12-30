"""Vigilancia 24/7: cada pocos minutos visitamos cada web conectada, como lo haría un cliente.

Guarda si respondió, en cuánto tiempo y cuándo vence su certificado SSL. Una web se da por
caída solo tras dos fallas seguidas (la segunda se confirma al minuto), así no hay falsas alarmas.
Solo se pide la página de inicio, igual que cualquier navegador: no hace falta verificar al dueño.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import and_, case, delete, func, or_, select
from sqlalchemy.orm import Session

from ..db import utcnow
from ..models import Site, SiteCheck
from ..scanner.checks import probe_tls
from ..scanner.net import Page, SafeFetcher, TargetError
from ..scanner.platform import detect_platform

CHECK_EVERY = timedelta(minutes=5)
LIVE_CHECK_EVERY = timedelta(seconds=25)  # mientras el dueño mira el Centro en vivo
LIVE_WINDOW = timedelta(seconds=60)  # cuánto dura el "lo estoy mirando" sin otra consulta
CONFIRM_AFTER = timedelta(minutes=1)  # tras una falla, la confirmamos pronto
DOWN_AFTER = 2  # fallas seguidas para avisar que la web está caída
KEEP_HISTORY = timedelta(days=30)
TIMEOUT = 10.0
CONNECT_TIMEOUT = 6.0  # al conectar una web, el usuario está esperando
BATCH = 40
WORKERS = 8
MAX_BODY = 256 * 1024
# La base gratuita (Neon) da 100 horas al mes y se duerme tras 5 min sin uso: las revisiones de rutina se
# guardan juntas. Una falla, una recuperación o el dueño mirando su panel se guardan en el momento.
SAVE_EVERY = timedelta(hours=1)
SAVE_RETRY = timedelta(minutes=5)  # si la base no responde
PRUNE_EVERY = timedelta(days=1)
MAX_PENDING = 20_000

log = logging.getLogger("kaizo.monitor")


@dataclass(frozen=True, slots=True)
class CheckResult:
    ok: bool
    status: int | None = None
    response_ms: int | None = None
    error: str = ""
    tls_status: str | None = None
    tls_expires_at: datetime | None = None
    platform: str | None = None


def _expires_at(tls: dict) -> datetime | None:
    try:
        return datetime.combine(date.fromisoformat(tls["expires"]), datetime.min.time())
    except (KeyError, TypeError, ValueError):
        return None


def check_site(domain: str, *, allow_private: bool, timeout: float = TIMEOUT) -> CheckResult:
    """Visita la página de inicio. Lanza TargetError si el dominio no existe o apunta a una red privada."""
    with SafeFetcher(allow_private=allow_private, timeout=timeout) as fetcher:
        fetcher.check_host(domain)  # antes de cualquier conexión: nunca tocamos redes internas
        with ThreadPoolExecutor(max_workers=2) as pool:
            tls_future = pool.submit(probe_tls, domain, timeout)
            # El certificado lo juzga probe_tls; aquí solo queremos saber si la web responde.
            page_future = pool.submit(fetcher.get, f"https://{domain}/", insecure=True, max_bytes=MAX_BODY)
            tls, page = tls_future.result(), page_future.result()
        if page is None:
            page = fetcher.get(f"http://{domain}/", insecure=True, max_bytes=MAX_BODY)
        return _result(page, tls, fetcher.last_error)


def _result(page: Page | None, tls: dict, error: str) -> CheckResult:
    tls_status = str(tls.get("status") or "unavailable")
    expires = _expires_at(tls) if tls_status == "ok" else None
    if page is None:
        return CheckResult(ok=False, error=error or "no respondió", tls_status=tls_status, tls_expires_at=expires)
    up = page.status < 500
    return CheckResult(
        ok=up,
        status=page.status,
        response_ms=page.elapsed_ms,
        error="" if up else f"error {page.status} del servidor",
        tls_status=tls_status,
        tls_expires_at=expires,
        platform=detect_platform(page).key,
    )


def safe_check(domain: str, *, allow_private: bool) -> CheckResult:
    """Como check_site, pero nunca lanza: un dominio que dejó de existir cuenta como caído."""
    try:
        return check_site(domain, allow_private=allow_private)
    except TargetError as exc:
        return CheckResult(ok=False, error=str(exc))
    except Exception as exc:  # una web rara nunca debe detener la vigilancia de las demás
        log.warning("Falló la revisión de %s: %s", domain, exc)
        return CheckResult(ok=False, error="no pudimos revisarla")


def record(db: Session, site: Site, result: CheckResult, now: datetime) -> None:
    """Guarda una revisión y actualiza el estado del sitio (sin hacer commit)."""
    db.add(
        SiteCheck(
            site_id=site.id,
            checked_at=now,
            ok=result.ok,
            status=result.status,
            response_ms=result.response_ms,
            error=result.error[:160] or None,
        )
    )
    site.monitor_checked_at = now
    if result.platform and (result.platform != "web" or site.platform is None):
        site.platform = result.platform
    if result.tls_status:
        site.tls_status = result.tls_status
        site.tls_expires_at = result.tls_expires_at
    if result.ok:
        site.monitor_status = "up"
        site.monitor_failures = 0
        site.monitor_down_since = None
        site.monitor_response_ms = result.response_ms
        return
    site.monitor_failures = (site.monitor_failures or 0) + 1
    if site.monitor_failures == 1:
        site.monitor_down_since = now  # desde cuándo falla (se muestra solo si se confirma)
    if site.monitor_failures >= DOWN_AFTER:
        site.monitor_status = "down"


def watch_live(db: Session, site: Site, now: datetime) -> None:
    """El dueño está mirando el Centro en vivo: su web se revisa cada ~30 s en vez de cada 5 min.
    Solo para webs verificadas, y se renueva como mucho cada 30 s (no escribe en cada consulta)."""
    if site.verified_at is None:
        return
    watcher.look(site.id, now + LIVE_WINDOW)
    if site.live_until is None or site.live_until < now + LIVE_WINDOW / 2:
        site.live_until = now + LIVE_WINDOW
        db.commit()


def due_sites(db: Session, now: datetime, limit: int = BATCH) -> list[Site]:
    """Sitios que toca revisar: nunca revisados, revisados hace 5 min, con una falla por confirmar
    o con su dueño mirando el Centro en vivo."""
    query = (
        select(Site)
        .where(
            or_(
                Site.monitor_checked_at.is_(None),
                Site.monitor_checked_at <= now - CHECK_EVERY,
                and_(Site.monitor_failures > 0, Site.monitor_checked_at <= now - CONFIRM_AFTER),
                and_(Site.live_until >= now, Site.monitor_checked_at <= now - LIVE_CHECK_EVERY),
            )
        )
        .order_by(Site.monitor_checked_at.is_not(None), Site.monitor_checked_at)  # los nunca revisados primero
        .limit(limit)
    )
    return list(db.scalars(query))


def run_due(
    session_factory: Callable[[], Session],
    *,
    allow_private: bool,
    check: Callable[..., CheckResult] = safe_check,
    limit: int = BATCH,
) -> int:
    """Una ronda de vigilancia. Las visitas van en paralelo y sin la base de datos abierta."""
    with session_factory() as db:
        targets = [(site.id, site.domain) for site in due_sites(db, utcnow(), limit)]
    if not targets:
        return 0
    results = _visit(targets, allow_private, check)
    now = utcnow()
    _save(session_factory, [(site_id, result, now) for (site_id, _), result in zip(targets, results, strict=True)])
    return len(targets)


def _visit(targets: list[tuple[int, str]], allow_private: bool, check: Callable[..., CheckResult]) -> list[CheckResult]:
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return list(pool.map(lambda target: check(target[1], allow_private=allow_private), targets))


def _save(session_factory: Callable[[], Session], checks: list[tuple[int, CheckResult, datetime]]) -> None:
    """Guarda las revisiones en orden, cada una con su hora real, y avisa si una web se cayó o volvió."""
    changes: list[tuple[int, str, str]] = []  # (sitio, "down" o "up", detalle) para avisar por WhatsApp
    with session_factory() as db:
        for site_id, result, now in checks:
            site = db.get(Site, site_id)
            if site is None:
                continue
            was_down, since = site.monitor_status == "down", site.monitor_down_since
            record(db, site, result, now)
            if not was_down and site.monitor_status == "down":
                changes.append((site.id, "down", result.error or "sin respuesta"))
            elif was_down and site.monitor_status == "up" and since is not None:
                changes.append((site.id, "up", duration_label(now - since)))
        db.commit()
    if changes:
        from . import whatsapp  # aquí: whatsapp usa servicios que importan este módulo

        for site_id, kind, detail in changes:
            whatsapp.status_changed(site_id, kind, detail, DOWN_AFTER)


@dataclass(slots=True)
class _Watched:
    id: int
    domain: str
    checked_at: datetime | None
    failures: int

    def due(self, now: datetime, live: bool) -> bool:
        if self.checked_at is None:
            return True
        wait = LIVE_CHECK_EVERY if live else CONFIRM_AFTER if self.failures else CHECK_EVERY
        return self.checked_at <= now - wait


class Watcher:
    """La vigilancia 24/7 con la agenda en memoria: visita las webs a su hora sin despertar la base."""

    def __init__(self) -> None:
        self._lock = threading.Lock()  # el panel puede pedir guardar mientras corre una ronda
        self._stale = threading.Event()  # se conectó o eliminó una web: hay que volver a leer la lista
        self._sites: list[_Watched] | None = None
        self._live: dict[int, datetime] = {}
        self._pending: list[tuple[int, CheckResult, datetime]] = []
        self._save_at: datetime | None = None
        self._prune_at: datetime | None = None

    def refresh(self) -> None:
        self._stale.set()

    def look(self, site_id: int, until: datetime) -> None:
        self._live[site_id] = until

    def flush(self, session_factory: Callable[[], Session]) -> None:
        """Guarda lo pendiente. Si la base falla, no se pierde: queda para el próximo intento."""
        with self._lock:
            if self._pending:
                _save(session_factory, self._pending)
                self._pending = []

    def _load(self, session_factory: Callable[[], Session], now: datetime) -> None:
        self._stale.clear()
        try:
            self.flush(session_factory)  # primero lo pendiente: así la base tiene el estado al día
            with session_factory() as db:
                if self._prune_at is None or now >= self._prune_at:
                    prune(db, now)
                    self._prune_at = now + PRUNE_EVERY
                rows = db.execute(select(Site.id, Site.domain, Site.monitor_checked_at, Site.monitor_failures)).all()
        except Exception:
            self._save_at = now + SAVE_RETRY
            raise
        self._sites = [_Watched(site_id, domain, at, failures or 0) for site_id, domain, at, failures in rows]
        self._save_at = now + SAVE_EVERY

    def run_round(
        self,
        session_factory: Callable[[], Session],
        *,
        allow_private: bool,
        check: Callable[..., CheckResult] = safe_check,
        now: datetime | None = None,
    ) -> int:
        """Una ronda: visita las webs que tocan y guarda solo si hace falta."""
        fixed = now
        now = fixed or utcnow()
        if self._sites is None or self._stale.is_set():
            self._load(session_factory, now)
        live = {site_id for site_id, until in list(self._live.items()) if until >= now}
        due = [site for site in self._sites or [] if site.due(now, site.id in live)]
        due.sort(key=lambda site: site.checked_at or datetime.min)  # las nunca revisadas primero
        due = due[:BATCH]
        urgent = False
        if due:
            results = _visit([(site.id, site.domain) for site in due], allow_private, check)
            done = fixed or utcnow()
            with self._lock:
                for site, result in zip(due, results, strict=True):
                    self._pending.append((site.id, result, done))
                    changed = site.failures > 0 if result.ok else site.failures < DOWN_AFTER
                    urgent = urgent or changed or site.checked_at is None or site.id in live
                    site.checked_at = done
                    site.failures = 0 if result.ok else site.failures + 1
                del self._pending[:-MAX_PENDING]
        if urgent:
            self.flush(session_factory)
        elif self._save_at is not None and now >= self._save_at:
            self._load(session_factory, now)  # la base ya está despierta: de paso se actualiza la lista
        return len(due)


watcher = Watcher()


def duration_label(span: timedelta) -> str:
    minutes = int(span.total_seconds() // 60)
    if minutes < 1:
        return "menos de 1 minuto"
    if minutes < 60:
        return f"{minutes} min"
    return f"{minutes // 60} h {minutes % 60} min"


def prune(db: Session, now: datetime) -> None:
    db.execute(delete(SiteCheck).where(SiteCheck.checked_at < now - KEEP_HISTORY))
    db.commit()


# ------------------------------------------------------------------ Lectura
def pct_label(value: float | None) -> str:
    if value is None:
        return "—"
    if value >= 100:
        return "100 %"
    return f"{min(value, 99.99):.2f}".rstrip("0").rstrip(".").replace(".", ",") + " %"


def uptime_ratio(db: Session, site_id: int, now: datetime) -> float | None:
    """Porcentaje de revisiones exitosas en las últimas 24 h (None si no hay revisiones)."""
    rows = db.execute(
        select(func.count(), func.sum(case((SiteCheck.ok, 1), else_=0))).where(
            SiteCheck.site_id == site_id, SiteCheck.checked_at >= now - timedelta(hours=24)
        )
    ).one()
    total, up = int(rows[0] or 0), int(rows[1] or 0)
    return up / total * 100 if total else None


def calm_since(db: Session, site: Site) -> datetime | None:
    """Desde cuándo la web no ha fallado ni una vez (o desde que la vigilamos)."""
    if site.monitor_status == "down" or site.monitor_failures:
        return None
    last_failure = db.scalar(select(func.max(SiteCheck.checked_at)).where(SiteCheck.site_id == site.id, SiteCheck.ok.is_(False)))
    if last_failure is not None:
        return db.scalar(
            select(func.min(SiteCheck.checked_at)).where(SiteCheck.site_id == site.id, SiteCheck.checked_at > last_failure)
        )
    return db.scalar(select(func.min(SiteCheck.checked_at)).where(SiteCheck.site_id == site.id))


def uptime_by_site(db: Session, site_ids: list[int], now: datetime) -> dict[int, str]:
    """Disponibilidad de las últimas 24 h de varios sitios a la vez (para la lista de sitios)."""
    if not site_ids:
        return {}
    rows = db.execute(
        select(SiteCheck.site_id, SiteCheck.ok).where(
            SiteCheck.site_id.in_(site_ids), SiteCheck.checked_at >= now - timedelta(hours=24)
        )
    ).all()
    totals: dict[int, list[int]] = {}
    for site_id, ok in rows:
        bucket = totals.setdefault(site_id, [0, 0])
        bucket[0] += 1 if ok else 0
        bucket[1] += 1
    return {site_id: pct_label(up / total * 100) for site_id, (up, total) in totals.items()}


def summary(db: Session, site: Site, now: datetime) -> dict | None:
    """Todo lo que muestra la tarjeta de Vigilancia 24/7. None si aún no hay revisiones."""
    if site.monitor_checked_at is None:
        return None
    start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
    rows = db.execute(
        select(SiteCheck.checked_at, SiteCheck.ok, SiteCheck.response_ms)
        .where(SiteCheck.site_id == site.id, SiteCheck.checked_at >= start)
        .order_by(SiteCheck.checked_at)
    ).all()
    hours: list[dict] = []
    for index in range(24):
        hour_start = start + timedelta(hours=index)
        in_hour = [ok for checked_at, ok, _ms in rows if hour_start <= checked_at < hour_start + timedelta(hours=1)]
        if not in_hour:
            state = "none"
        elif all(in_hour):
            state = "up"
        elif any(in_hour):
            state = "partial"
        else:
            state = "down"
        hours.append({"state": state, "hours_ago": 23 - index})
    oks = [ok for _at, ok, _ms in rows if _at >= now - timedelta(hours=24)]
    speeds = [ms for _at, ok, ms in rows if ok and ms is not None]
    tls_days = (site.tls_expires_at - now).days if site.tls_expires_at else None
    return {
        "status": site.monitor_status or ("down" if site.monitor_failures else "up"),
        "confirming": bool(site.monitor_failures) and site.monitor_status != "down",
        "checked_at": site.monitor_checked_at,
        "down_since": site.monitor_down_since,
        "response_ms": site.monitor_response_ms,
        "avg_ms": round(sum(speeds) / len(speeds)) if speeds else None,
        "uptime": pct_label(sum(oks) / len(oks) * 100) if oks else "—",
        "hours": hours,
        "tls_status": site.tls_status,
        "tls_days": tls_days,
    }


def ago(when: datetime | None, now: datetime | None = None) -> str:
    """'hace 3 min' (fechas en UTC sin zona)."""
    if when is None:
        return "—"
    seconds = int(((now or datetime.now(UTC).replace(tzinfo=None)) - when).total_seconds())
    if seconds < 60:
        return "hace unos segundos"
    if seconds < 3600:
        return f"hace {seconds // 60} min"
    if seconds < 86400:
        return f"hace {seconds // 3600} h"
    return f"hace {seconds // 86400} d"
