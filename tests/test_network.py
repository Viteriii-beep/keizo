"""Red Keizo: una IP que ataca webs de varios dueños queda frenada en todas."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import network

from .conftest import BROWSER_UA, signup, unique_domain
from .test_sites_and_agent import attack, create_key, report_payload

BOT_IP = "45.155.205.233"  # IP pública
OTHER_BOT = "185.220.101.4"


@pytest.fixture(autouse=True)
def no_cache(monkeypatch):
    monkeypatch.setattr(network, "CACHE_SECONDS", 0)


@pytest.fixture
def owner(monkeypatch):
    """Crea dueños nuevos, cada uno con su web verificada y la clave de su agente."""
    import app.services.sites as sites_service

    monkeypatch.setattr(sites_service, "verify_any", lambda *a, **k: "dns")
    clients: list[TestClient] = []

    def make(client: TestClient | None = None) -> tuple[TestClient, str]:
        if client is None:
            client = TestClient(app, headers={"user-agent": BROWSER_UA})
            client.__enter__()
            clients.append(client)
            signup(client)
        response = client.post("/panel/sitios", data={"domain": unique_domain("red")}, follow_redirects=False)
        site_id = int(response.headers["location"].rsplit("/", 1)[1])
        client.post(f"/panel/sitios/{site_id}/verificar", data={"method": "dns"}, follow_redirects=False)
        return client, create_key(client, site_id)

    yield make
    for client in clients:
        client.__exit__(None, None, None)


def report(client: TestClient, key: str, *events: dict, version: str | None = None) -> dict:
    payload = report_payload(*events)
    if version is not None:
        payload["blocklist_version"] = version
    response = client.post("/api/v1/agent/report", json=payload, headers={"Authorization": f"Bearer {key}"})
    assert response.status_code == 202, response.text
    return response.json()["blocklist"]


def uid() -> str:
    import uuid

    return uuid.uuid4().hex[:16]


def test_an_ip_that_attacks_two_owners_is_stopped_across_the_network(owner) -> None:
    client_a, key_a = owner()
    client_b, key_b = owner()
    client_c, key_c = owner()

    report(client_a, key_a, attack(uid(), "sqli", BOT_IP))
    assert BOT_IP not in report(client_c, key_c).get("ips", [])  # un solo dueño: todavía no

    report(client_b, key_b, attack(uid(), "promptinj", BOT_IP))
    answer = report(client_c, key_c)
    assert BOT_IP in answer["ips"] and answer["ttl"] == network.TTL_SECONDS

    # Con la versión al día, el panel no reenvía la lista (solo la confirma).
    again = report(client_c, key_c, version=answer["version"])
    assert again["version"] == answer["version"] and "ips" not in again


def test_one_owner_cannot_put_ips_on_the_network(owner) -> None:
    client, key_1 = owner()
    _, key_2 = owner(client)  # segunda web del mismo dueño
    report(client, key_1, attack(uid(), "sqli", OTHER_BOT))
    answer = report(client, key_2, attack(uid(), "sqli", OTHER_BOT))
    assert OTHER_BOT not in answer.get("ips", [])


def test_only_clear_attacks_from_public_ips_count(owner) -> None:
    client_a, key_a = owner()
    client_b, key_b = owner()
    weak = attack(uid(), "sqli", "91.92.93.94") | {"score": 3}
    flood = attack(uid(), "ratelimit", "91.92.93.95")
    lan = attack(uid(), "sqli", "192.168.1.20")
    report(client_a, key_a, weak, flood, lan)
    answer = report(
        client_b,
        key_b,
        attack(uid(), "sqli", "91.92.93.94") | {"score": 3},
        attack(uid(), "ratelimit", "91.92.93.95"),
        attack(uid(), "sqli", "192.168.1.20"),
    )
    assert not {"91.92.93.94", "91.92.93.95", "192.168.1.20"} & set(answer.get("ips", []))
