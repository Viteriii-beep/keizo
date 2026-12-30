"""La vigilancia sigue cada 5 min sin despertar la base gratuita (Neon): guarda junto lo rutinario y al instante lo importante."""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.db import SessionLocal, engine, utcnow
from app.models import Site, SiteCheck
from app.services import monitor, whatsapp
from app.services.monitor import CheckResult, Watcher

UP = CheckResult(ok=True, status=200, response_ms=120, tls_status="ok")
DOWN = CheckResult(ok=False, error="no respondió", tls_status="ok")


class Counter:
    """Fábrica de sesiones que cuenta cuántas veces se abrió la base."""

    def __init__(self) -> None:
        self.opened = 0
        self.broken = False

    def __call__(self):
        self.opened += 1
        if self.broken:
            raise RuntimeError("base apagada")
        return SessionLocal()


def saved(site_id: int) -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(SiteCheck).where(SiteCheck.site_id == site_id)) or 0


@pytest.fixture
def world(verified_site, monkeypatch):
    site_id, domain = verified_site
    alerts: list[tuple[str, str]] = []
    monkeypatch.setattr(whatsapp, "status_changed", lambda _id, kind, detail, _n: alerts.append((kind, detail)))
    answer = {"now": UP}
    visits: list[str] = []

    def check(target: str, *, allow_private: bool) -> CheckResult:
        if target == domain:
            visits.append(target)
            return answer["now"]
        return UP

    base, watcher, start = Counter(), Watcher(), utcnow()

    def at(minutes: float) -> None:
        # Las otras pruebas dejan más sitios que un lote: aquí solo interesa este.
        if watcher._sites is None:
            watcher._load(base, start)
        watcher._sites = [s for s in watcher._sites or [] if s.id == site_id]
        watcher.run_round(base, allow_private=True, check=check, now=start + timedelta(minutes=minutes))

    return site_id, watcher, base, at, answer, visits, alerts


def test_routine_checks_run_every_five_minutes_without_touching_the_database(world) -> None:
    site_id, _watcher, base, at, _answer, visits, _alerts = world
    at(0)  # primera revisión: se guarda en el momento
    opened, before = base.opened, saved(site_id)
    for minute in range(1, 59):
        at(minute)
    assert len(visits) == 12  # minuto 0, 5, 10 ... 55
    assert base.opened == opened and saved(site_id) == before
    at(60)
    assert base.opened > opened and saved(site_id) == before + 12  # todas, con su hora real
    with SessionLocal() as db:
        times = db.scalars(select(SiteCheck.checked_at).where(SiteCheck.site_id == site_id).order_by(SiteCheck.checked_at)).all()
    assert times[-1] - times[-2] == timedelta(minutes=5)


def test_a_failure_and_the_recovery_are_saved_and_alerted_at_once(world) -> None:
    site_id, _watcher, _base, at, answer, _visits, alerts = world
    at(0)
    answer["now"] = DOWN
    at(5)
    assert alerts == []  # una sola falla no es una caída
    at(6)
    assert alerts == [("down", "no respondió")]
    with SessionLocal() as db:
        assert db.get(Site, site_id).monitor_status == "down"
    at(7)
    at(8)
    assert len(alerts) == 1
    answer["now"] = UP
    at(9)
    assert alerts[1] == ("up", "4 min")


def test_owner_looking_live_gets_every_check_at_once(world) -> None:
    site_id, watcher, _base, at, _answer, _visits, _alerts = world
    at(0)
    before = saved(site_id)
    watcher.look(site_id, utcnow() + timedelta(minutes=2))
    at(0.5)
    assert saved(site_id) == before + 1


def test_nothing_is_lost_if_the_database_is_off(world) -> None:
    site_id, watcher, base, at, _answer, visits, _alerts = world
    at(0)
    before = saved(site_id)
    base.broken = True
    for minute in (5, 10):
        at(minute)
    with pytest.raises(RuntimeError):
        at(60)
    at(61)  # sigue vigilando
    base.broken = False
    watcher.flush(base)
    assert saved(site_id) == before + len(visits) - 1


def test_opening_the_panel_saves_what_was_pending(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    before = saved(site_id)
    monitor.watcher._pending.append((site_id, UP, utcnow()))
    assert user_client.get(f"/panel/sitios/{site_id}").status_code == 200
    assert saved(site_id) == before + 1


def test_connecting_a_site_updates_the_schedule(user_client: TestClient, verified_site) -> None:
    assert monitor.watcher._stale.is_set()


def test_health_and_quiet_follow_ups_leave_the_database_asleep(browser: TestClient) -> None:
    from sqlalchemy import event

    browser.get("/health")
    whatsapp.follow_open_fights()
    whatsapp._open_fights.clear()
    queries: list[str] = []

    def spy(_conn, _cursor, statement, *_rest) -> None:
        queries.append(statement)

    event.listen(engine, "before_cursor_execute", spy)
    try:
        assert browser.get("/health").json()["ok"] is True
        whatsapp.follow_open_fights()
    finally:
        event.remove(engine, "before_cursor_execute", spy)
    assert queries == []
