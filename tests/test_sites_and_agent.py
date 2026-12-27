"""Sitios, clave del agente, ingesta de ataques, panel en vivo y sello.

Incluye una prueba de punta a punta con el agente real (kaizo_agent) bloqueando
ataques y reportándolos a la plataforma.
"""

from __future__ import annotations

import re
import time

import pytest
from fastapi.testclient import TestClient
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from app.main import app

from .conftest import BROWSER_UA, signup, unique_domain


def create_key(client: TestClient, site_id: int) -> str:
    response = client.post(f"/panel/sitios/{site_id}/clave")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    match = re.search(r'id="api-key">(kz_[A-Za-z0-9_-]+)<', response.text)
    assert match, "La clave debe mostrarse una vez"
    return match.group(1)


def report_payload(*events: dict, inspected: int = 10) -> dict:
    return {
        "agent": {"version": "0.1.0", "mode": "block", "hostname": "srv-1", "runtime": "python 3.13"},
        "stats": {"inspected": inspected, "blocked": len(events), "monitored": 0},
        "events": list(events),
    }


def attack(uid: str, category: str = "sqli", ip: str = "203.0.113.9") -> dict:
    return {
        "id": uid,
        "timestamp": time.time(),
        "action": "block",
        "status": 403,
        "client_ip": ip,
        "method": "GET",
        "path": "/buscar?q=1'+OR+'1'='1",
        "score": 10,
        "categories": [category],
        "rules": ["sqli-tautology"],
        "snippet": "1' or '1'='1",
        "user_agent": "sqlmap/1.7",
    }


# ----------------------------------------------------------------- Sitios
def test_new_site_works_at_once_and_offers_a_simple_confirmation(user_client: TestClient) -> None:
    domain = unique_domain()
    response = user_client.post("/panel/sitios", data={"domain": domain}, follow_redirects=False)
    site_id = response.headers["location"].rsplit("/", 1)[1]
    page = user_client.get(response.headers["location"]).text
    assert "Centro en vivo" in page and "Tu web ya está conectada y vigilada" in page
    assert f'href="/panel/sitios/{site_id}/confirmar"' in page
    # Lo que exige ser el dueño queda para después de confirmar.
    assert "Crear clave del agente" not in page and "/badge/" not in page
    confirm = user_client.get(f"/panel/sitios/{site_id}/confirmar").text
    assert f"Confirma que {domain} es tuya" in confirm and "kaizo-verify=" in confirm


def test_unverified_sites_cannot_get_an_agent_key(user_client: TestClient) -> None:
    response = user_client.post("/panel/sitios", data={"domain": unique_domain()}, follow_redirects=False)
    site_id = response.headers["location"].rsplit("/", 1)[1]
    created = user_client.post(f"/panel/sitios/{site_id}/clave", follow_redirects=False)
    assert created.status_code == 303 and "kz_" not in created.text


def test_confirm_page_sends_verified_sites_back_to_their_panel(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    response = user_client.get(f"/panel/sitios/{site_id}/confirmar", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == f"/panel/sitios/{site_id}"


def test_invalid_site_domain_is_rejected(user_client: TestClient) -> None:
    response = user_client.post("/panel/sitios", data={"domain": "localhost"})
    assert response.status_code == 400 and "no parece válido" in response.text


def test_verified_site_shows_dashboard_and_install_instructions(user_client: TestClient, verified_site) -> None:
    site_id, _domain = verified_site
    page = user_client.get(f"/panel/sitios/{site_id}")
    assert page.status_code == 200
    assert "Esperando al agente" in page.text
    assert "KaizoMiddleware" in page.text and "kaizo-agent proxy" in page.text
    assert "https://kaizo.test" in page.text  # la URL pública correcta en las instrucciones


def test_users_cannot_see_other_users_sites(verified_site) -> None:
    site_id, _ = verified_site
    with TestClient(app, headers={"user-agent": BROWSER_UA}) as intruder:
        signup(intruder)
        assert intruder.get(f"/panel/sitios/{site_id}").status_code == 404
        assert intruder.post(f"/panel/sitios/{site_id}/clave").status_code == 404


def test_api_key_is_shown_once_and_rotation_revokes_old_key(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    old_key = create_key(user_client, site_id)
    assert old_key not in user_client.get(f"/panel/sitios/{site_id}").text  # nunca se vuelve a mostrar
    new_key = create_key(user_client, site_id)
    assert user_client.get("/api/v1/agent/ping", headers={"Authorization": f"Bearer {old_key}"}).status_code == 401
    assert user_client.get("/api/v1/agent/ping", headers={"Authorization": f"Bearer {new_key}"}).status_code == 200


# ------------------------------------------------------------- API agente
def test_report_requires_a_valid_key(browser: TestClient) -> None:
    response = browser.post("/api/v1/agent/report", json=report_payload(), headers={"Authorization": "Bearer kz_falsa"})
    assert response.status_code == 401
    assert response.json()["detail"] == "Clave del agente inválida"


def test_report_is_stored_deduplicated_and_shown_live(user_client: TestClient, verified_site) -> None:
    site_id, _domain = verified_site
    key = create_key(user_client, site_id)
    headers = {"Authorization": f"Bearer {key}"}

    first = user_client.post(
        "/api/v1/agent/report", json=report_payload(attack("evt00000001"), attack("evt00000002", "xss")), headers=headers
    )
    assert first.status_code == 202 and first.json()["accepted"] == 2
    # El agente reintenta el mismo lote: no se duplica.
    again = user_client.post("/api/v1/agent/report", json=report_payload(attack("evt00000001")), headers=headers)
    assert again.json()["accepted"] == 0

    page = user_client.get(f"/panel/sitios/{site_id}")
    assert "Protegiendo ahora" in page.text
    assert "Inyección SQL" in page.text
    assert "203.0.113.9" in page.text
    assert "1&#39; or &#39;1&#39;=&#39;1" in page.text  # evidencia mostrada y escapada


def test_malformed_report_is_rejected(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    key = create_key(user_client, site_id)
    bad = report_payload(attack("x"))  # id demasiado corto
    response = user_client.post("/api/v1/agent/report", json=bad, headers={"Authorization": f"Bearer {key}"})
    assert response.status_code == 422


def test_oversized_report_is_rejected(browser: TestClient) -> None:
    response = browser.post(
        "/api/v1/agent/report",
        content=b"x" * 1_100_000,
        headers={"content-type": "application/json", "Authorization": "Bearer kz_x"},
    )
    assert response.status_code == 413


def test_badge_reflects_protection(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    page = user_client.get(f"/panel/sitios/{site_id}")
    public_id = re.search(r"/badge/([A-Za-z0-9_-]+)\.svg", page.text).group(1)
    inactive = user_client.get(f"/badge/{public_id}.svg")
    assert inactive.headers["content-type"].startswith("image/svg+xml")
    assert "Protección inactiva" in inactive.text

    key = create_key(user_client, site_id)
    user_client.post(
        "/api/v1/agent/report", json=report_payload(attack("evt-badge-01")), headers={"Authorization": f"Bearer {key}"}
    )
    active = user_client.get(f"/badge/{public_id}.svg")
    assert "Protegido · 1 ataques bloqueados" in active.text
    assert active.headers["cross-origin-resource-policy"] == "cross-origin"


# ---------------------------------------------------------- De punta a punta
def test_real_agent_blocks_attacks_and_reports_them_to_the_platform(user_client: TestClient, verified_site) -> None:
    """El agente real protege una app, bloquea ataques y el panel los muestra."""
    from kaizo_agent import AgentConfig, Kaizo, KaizoMiddleware
    from kaizo_agent.reporter import Reporter

    site_id, _ = verified_site
    key = create_key(user_client, site_id)

    def transport(payload: dict) -> bool:  # el agente "envía" a la plataforma de prueba
        response = user_client.post("/api/v1/agent/report", json=payload, headers={"Authorization": f"Bearer {key}"})
        return response.status_code == 202

    agent = Kaizo(AgentConfig(rate_limit_requests=10**6, ban_after_blocks=10**6))
    agent.reporter = Reporter(transport, stats_provider=agent.stats.snapshot)
    agent._sinks.append(agent.reporter.submit)

    async def home(_request):
        return PlainTextResponse("tienda")

    customer_app = Starlette(routes=[Route("/{path:path}", home)])
    customer_app.add_middleware(KaizoMiddleware, agent=agent)

    with TestClient(customer_app, headers={"user-agent": BROWSER_UA}) as visitor:
        assert visitor.get("/productos").status_code == 200
        assert visitor.get("/buscar", params={"q": "1' OR '1'='1"}).status_code == 403
        assert visitor.get("/.env").status_code == 403
        assert visitor.get("/", headers={"user-agent": "sqlmap/1.7"}).status_code == 403

    agent.reporter.close(timeout=5)
    page = user_client.get(f"/panel/sitios/{site_id}")
    assert "Protegiendo ahora" in page.text
    for label in ("Inyección SQL", "Archivos secretos", "Robot de ataque"):
        assert label in page.text, label


@pytest.mark.parametrize("path", ["/panel", "/panel/sitios/1"])
def test_panel_pages_are_private(browser: TestClient, path: str) -> None:
    assert browser.get(path, follow_redirects=False).status_code == 303
