"""Panel del dueño: empezar de 0 sin borrar nada, cifras en vivo y etiqueta de Google."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from app.db import SessionLocal
from app.models import AppSetting, PageView, User
from app.services import owner
from app.services.metrics import dashboard

from .conftest import signup

ADMIN = ("admin", "clave-de-prueba")
CODE = "AbC123_-" * 5


@pytest.fixture(autouse=True)
def clean():
    yield
    with SessionLocal() as db:
        for key in (owner.METRICS_SINCE, owner.GOOGLE_CODE):
            row = db.get(AppSetting, key)
            if row is not None:
                db.delete(row)
        db.commit()


def numbers() -> dict:
    with SessionLocal() as db:
        return dashboard(db, base=owner.metrics_since(db))


def visit(client) -> None:
    client.post("/t", json={"p": "/"}, headers={"origin": "http://testserver"})


def test_start_from_zero_hides_the_past_without_deleting_it(browser, robot):
    visit(browser)
    signup(browser)
    with SessionLocal() as db:
        rows = [db.scalar(select(func.count()).select_from(model)) for model in (PageView, User)]
    robot.post("/admin/metricas/cero", auth=ADMIN)
    data = numbers()
    assert not any(data["cards"].values()) and not any(step["value"] for step in data["funnel"])
    assert not data["recent"] and not any(day["visitors"] or day["scans"] for day in data["daily"])
    with SessionLocal() as db:
        assert rows == [db.scalar(select(func.count()).select_from(model)) for model in (PageView, User)]

    visit(browser)
    assert numbers()["cards"]["visitors_today"] == 1
    robot.post("/admin/metricas/todo", auth=ADMIN)
    assert numbers()["cards"]["users_total"] == rows[1]


def test_only_the_owner_can_use_it(browser):
    assert browser.get("/admin/metricas").status_code == 401
    browser.post("/admin/metricas/cero")
    browser.post("/admin/google", data={"code": CODE})
    with SessionLocal() as db:
        assert owner.metrics_since(db) is None and owner.google_code(db) == ""
    assert "Visitantes hoy" in browser.get("/admin/metricas", auth=ADMIN).text
    assert 'data-live-metrics="/admin/metricas"' in browser.get("/admin", auth=ADMIN).text


def test_google_tag_goes_on_the_home_page(browser):
    assert "google-site-verification" not in browser.get("/").text
    bad = browser.post("/admin/google", data={"code": '"><script>alert(1)</script>'}, auth=ADMIN, follow_redirects=False)
    assert "google=error" in bad.headers["location"]
    browser.post("/admin/google", data={"code": f'<meta name="google-site-verification" content="{CODE}" />'}, auth=ADMIN)
    assert f'<meta name="google-site-verification" content="{CODE}">' in browser.get("/").text
