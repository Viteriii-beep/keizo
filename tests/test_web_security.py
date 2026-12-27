"""Seguridad de la propia plataforma: CSRF, cabeceras y cookies."""

from __future__ import annotations

from fastapi.testclient import TestClient

from .conftest import signup


def test_cross_site_form_post_is_blocked(browser: TestClient) -> None:
    response = browser.post("/scan", data={"domain": "x.com"}, headers={"origin": "https://evil.example"})
    assert response.status_code == 403


def test_same_site_form_post_is_allowed(browser: TestClient) -> None:
    response = browser.post("/scan", data={"domain": "127.0.0.1"}, headers={"origin": "http://testserver"})
    assert response.status_code == 400  # llegó a la app (dominio inválido), no fue bloqueado por CSRF


def test_cookies_are_httponly_and_samesite(browser: TestClient) -> None:
    signup(browser)
    response = browser.post("/entrar", data={"email": "x@y.com", "password": "z"})
    home = browser.get("/")
    raw = home.headers.get_list("set-cookie") + response.headers.get_list("set-cookie")
    for header in raw:
        lower = header.lower()
        assert "httponly" in lower and "samesite=lax" in lower


def test_api_is_not_subject_to_form_csrf_but_needs_a_key(browser: TestClient) -> None:
    response = browser.post("/api/v1/agent/report", json={"agent": {"version": "1"}}, headers={"origin": "https://evil.example"})
    assert response.status_code == 401


def test_static_files_are_served(browser: TestClient) -> None:
    assert browser.get("/static/style.css").status_code == 200
    assert browser.get("/static/icon.svg").headers["content-type"].startswith("image/svg")
