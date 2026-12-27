"""Métricas 100 % reales: solo cuentan personas con navegador real."""

from __future__ import annotations

from fastapi.testclient import TestClient

import app.routes.public as public
from app.db import SessionLocal
from app.services.metrics import dashboard

from .conftest import signup, unique_domain
from .test_public import fake_result

ADMIN = ("admin", "clave-de-prueba")


def counts() -> dict:
    with SessionLocal() as db:
        return dashboard(db)["cards"]


def beacon(client: TestClient, path: str = "/") -> int:
    return client.post("/t", json={"p": path}, headers={"origin": "http://testserver"}).status_code


def test_admin_requires_password(browser: TestClient) -> None:
    assert browser.get("/admin").status_code == 401
    assert browser.get("/admin", auth=("admin", "incorrecta")).status_code == 401


def test_admin_login_uses_the_kaizo_design_not_the_browser_popup(browser: TestClient) -> None:
    page = browser.get("/admin")
    assert page.status_code == 401 and "www-authenticate" not in page.headers  # sin ventana gris
    assert "Panel del dueño" in page.text and 'action="/admin"' in page.text
    assert 'href="/registro"' in page.text and "Crear cuenta gratis" in page.text  # los clientes van a su cuenta
    assert "Solo personas reales" not in page.text  # nada de las métricas sin entrar


def test_admin_signs_in_with_the_form_and_signs_out(browser: TestClient) -> None:
    wrong = browser.post("/admin", data={"user": "admin", "password": "incorrecta"}, follow_redirects=False)
    assert wrong.status_code == 401 and "Usuario o contraseña incorrectos" in wrong.text
    assert "kz_admin" not in browser.cookies

    done = browser.post("/admin", data={"user": ADMIN[0], "password": ADMIN[1]}, follow_redirects=False)
    assert done.status_code == 303 and done.headers["location"] == "/admin"
    cookie = done.headers["set-cookie"]
    assert "kz_admin=" in cookie and "HttpOnly" in cookie and "samesite=strict" in cookie.lower()
    assert "Solo personas reales" in browser.get("/admin").text

    browser.post("/admin/salir")
    assert browser.get("/admin").status_code == 401


def test_a_forged_admin_session_is_rejected(browser: TestClient) -> None:
    browser.cookies.set("kz_admin", "9999999999.0000000000000000000000000000000000000000000000000000000000000000", path="/admin")
    assert browser.get("/admin").status_code == 401


def test_real_browser_visit_counts(browser: TestClient) -> None:
    before = counts()["visitors_total"]
    browser.get("/")
    assert beacon(browser) == 204
    assert counts()["visitors_total"] == before + 1


def test_page_load_without_javascript_confirmation_does_not_count(browser: TestClient) -> None:
    before = counts()["visitors_total"]
    browser.get("/")  # un robot que descarga el HTML pero no ejecuta JavaScript
    assert counts()["visitors_total"] == before


def test_robots_never_count(robot: TestClient) -> None:
    before = counts()["visitors_total"]
    robot.get("/")
    assert beacon(robot) == 204
    assert counts()["visitors_total"] == before


def test_admins_own_visits_never_count(browser: TestClient) -> None:
    browser.get("/admin", auth=ADMIN)  # marca este navegador como del equipo
    before = counts()["visitors_total"]
    beacon(browser)
    assert counts()["visitors_total"] == before


def test_robot_scans_are_excluded_from_metrics(robot: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(public, "run_quick_scan", lambda domain, allow_private=False: fake_result(domain))
    before = counts()["scans_total"]
    robot.post("/scan", data={"domain": unique_domain("robot")})
    assert counts()["scans_total"] == before


def test_funnel_and_dashboard_show_real_activity(browser: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(public, "run_quick_scan", lambda domain, allow_private=False: fake_result(domain))
    domain = unique_domain("real")
    browser.get("/")
    beacon(browser)
    browser.post("/scan", data={"domain": domain})
    signup(browser)

    with TestClient(browser.app, headers={"user-agent": "Mozilla/5.0 (Macintosh)"}) as admin:
        page = admin.get("/admin", auth=ADMIN)
    assert page.status_code == 200
    assert "Solo personas reales" in page.text
    assert domain in page.text
    funnel = {step["label"]: step["value"] for step in dashboard(SessionLocal())["funnel"]}
    assert funnel["Analizaron una web"] >= 1
    assert funnel["Crearon su cuenta"] >= 1


def test_beacon_rejects_garbage(browser: TestClient) -> None:
    before = counts()["visitors_total"]
    assert browser.post("/t", content=b"no-json", headers={"content-type": "application/json"}).status_code == 204
    assert browser.post("/t", json={"p": "https://evil.example"}).status_code == 204
    assert counts()["visitors_total"] == before
