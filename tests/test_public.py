"""Flujo público: análisis gratis, reporte, verificación anónima y análisis profundo."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import app.routes.public as public
from app.main import app
from app.scanner.findings import Report

from .conftest import BROWSER_UA, unique_domain


def fake_result(domain: str, kind: str = "quick") -> dict:
    report = Report(domain, kind)
    report.fail("missing_csp")
    report.ok("Tu web responde (120 ms)")
    report.meta.update(
        tls={"status": "ok", "issuer": "Let's Encrypt", "days_left": 60, "expires": "2027-02-07", "version": "TLSv1.3"},
        response_ms=120,
    )
    return report.to_dict()


@pytest.fixture(autouse=True)
def fake_scanner(monkeypatch):
    monkeypatch.setattr(public, "run_quick_scan", lambda domain, allow_private=False: fake_result(domain))
    monkeypatch.setattr(public, "run_deep_scan", lambda domain, allow_private=False: fake_result(domain, "deep"))


def test_home_page_renders_with_security_headers(browser: TestClient) -> None:
    response = browser.get("/")
    assert response.status_code == 200
    assert "Tu web, protegida" in response.text
    assert "kz_vid" in response.cookies
    csp = response.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "script-src 'self'" in csp
    assert response.headers["x-content-type-options"] == "nosniff"
    assert 'style="' not in response.text  # la CSP estricta no permite estilos en línea


def test_invalid_domain_shows_friendly_error(browser: TestClient) -> None:
    response = browser.post("/scan", data={"domain": "127.0.0.1"})
    assert response.status_code == 400
    assert "no parece válido" in response.text


def test_quick_scan_creates_a_shareable_report(browser: TestClient) -> None:
    domain = unique_domain("panaderia")
    response = browser.post("/scan", data={"domain": f"https://{domain.upper()}/contacto"}, follow_redirects=False)
    assert response.status_code == 303
    report = browser.get(response.headers["location"])
    assert report.status_code == 200
    assert domain in report.text
    assert "Falta la Política de Seguridad de Contenido" in report.text
    assert "Hacer el análisis profundo" in report.text
    # Cualquiera con el enlace puede ver un análisis rápido (es información pública).
    with TestClient(app) as stranger:
        assert stranger.get(response.headers["location"]).status_code == 200


def test_unknown_report_is_a_friendly_404(browser: TestClient) -> None:
    response = browser.get("/r/no-existe")
    assert response.status_code == 404
    assert "No encontramos esa página" in response.text


def test_deep_scan_requires_verification(browser: TestClient) -> None:
    response = browser.post("/profundo", data={"domain": unique_domain()})
    assert response.status_code == 403
    assert "Primero verifica tu web" in response.text


def test_anonymous_verification_and_private_deep_report(browser: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(public, "verify_any", lambda *a, **k: "dns")
    domain = unique_domain("tienda")

    page = browser.get("/verificar", params={"d": domain})
    assert page.status_code == 200
    assert "kaizo-verify=" in page.text
    assert "_kaizo" in page.text

    verified = browser.post("/verificar", data={"domain": domain, "method": "dns"}, follow_redirects=False)
    assert verified.status_code == 303
    assert "Comprobamos que" in browser.get(verified.headers["location"]).text

    deep = browser.post("/profundo", data={"domain": domain}, follow_redirects=False)
    assert deep.status_code == 303
    report_url = deep.headers["location"]
    assert "Análisis profundo" in browser.get(report_url).text
    with TestClient(app, headers={"user-agent": BROWSER_UA}) as stranger:
        assert stranger.get(report_url).status_code == 404


def test_failed_verification_explains_what_to_do(browser: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(public, "verify_any", lambda *a, **k: None)
    domain = unique_domain()
    browser.get("/verificar", params={"d": domain})
    response = browser.post("/verificar", data={"domain": domain, "method": "dns"})
    assert "Todavía no vemos el código en tu web" in response.text and "Seguimos comprobando" in response.text


def test_health_endpoint(browser: TestClient) -> None:
    body = browser.get("/health").json()
    assert body["ok"] is True and body["version"]
