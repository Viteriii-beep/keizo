"""Centro en vivo: tu web dentro del domo de Keizo, con los ataques y revisiones reales."""

from __future__ import annotations

import json
import re
import time
from datetime import timedelta

from fastapi.testclient import TestClient

from app.db import SessionLocal, utcnow
from app.main import app
from app.models import Site
from app.services import live, monitor
from app.services.monitor import CheckResult

from .conftest import BROWSER_UA, signup
from .test_sites_and_agent import attack, create_key, report_payload

UP = CheckResult(ok=True, status=200, response_ms=210, tls_status="ok", platform="wordpress")


def live_data(html: str) -> dict:
    match = re.search(r'<script type="application/json" id="live-data">(.*?)</script>', html, re.S)
    assert match, "La página debe traer la foto inicial del Centro en vivo"
    return json.loads(match.group(1))


def poll(client: TestClient, site_id: int, cursor: dict) -> dict:
    response = client.get(f"/panel/sitios/{site_id}/en-vivo.json", params=cursor)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return response.json()


def record_check(site_id: int, result: CheckResult = UP, minutes_ago: float = 0) -> None:
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        assert site is not None
        monitor.record(db, site, result, utcnow() - timedelta(minutes=minutes_ago))
        db.commit()


def test_verified_site_opens_with_the_live_center(user_client: TestClient, verified_site) -> None:
    site_id, domain = verified_site
    html = user_client.get(f"/panel/sitios/{site_id}").text
    assert f"Lo que pasa en {domain} ahora mismo" in html
    assert "Centro en vivo" in html and "EN VIVO" in html and "/static/live.js" in html
    assert f'data-live="/panel/sitios/{site_id}/en-vivo.json"' in html
    data = live_data(html)
    assert data["cursor"] == {"a": 0, "c": 0} and data["feed"] == []
    assert "Todo tranquilo" in html  # sin datos no se inventa nada


def test_new_attacks_arrive_live_with_a_stable_direction(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    cursor = live_data(user_client.get(f"/panel/sitios/{site_id}").text)["cursor"]
    key = create_key(user_client, site_id)
    headers = {"Authorization": f"Bearer {key}"}
    user_client.post(
        "/api/v1/agent/report", json=report_payload(attack("evtlive0001"), attack("evtlive0002", "xss")), headers=headers
    )

    data = poll(user_client, site_id, cursor)
    attacks = [e for e in data["events"] if e["kind"] == "attack"]
    assert [e["label"] for e in attacks] == ["Inyección SQL", "Código malicioso en la página"]
    assert all(e["blocked"] and e["ip"] == "203.0.113.9" for e in attacks)
    assert attacks[0]["angle"] == attacks[1]["angle"] == live.ip_angle("203.0.113.9")  # misma IP, misma dirección
    assert data["stats"]["blocked_today"] == 2 and data["stats"]["agent"] == "online"

    # Con el cursor nuevo ya no se repiten.
    again = poll(user_client, site_id, data["cursor"])
    assert again["events"] == []


def test_the_scene_mode_follows_the_real_state(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    html = user_client.get(f"/panel/sitios/{site_id}").text
    assert 'data-live-mode="watch"' in html and "Vigilancia 24/7" in html  # sin agente: solo vigila

    key = create_key(user_client, site_id)
    user_client.post("/api/v1/agent/report", json=report_payload(), headers={"Authorization": f"Bearer {key}"})
    assert 'data-live-mode="shield"' in user_client.get(f"/panel/sitios/{site_id}").text  # agente en línea

    for minutes in (2, 1):
        record_check(site_id, CheckResult(ok=False, status=None, response_ms=None, error="Sin respuesta"), minutes_ago=minutes)
    html = user_client.get(f"/panel/sitios/{site_id}").text
    assert 'data-live-mode="down"' in html and "Web caída" in html


def test_checks_of_the_24_7_watch_arrive_live(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    cursor = live_data(user_client.get(f"/panel/sitios/{site_id}").text)["cursor"]
    record_check(site_id, minutes_ago=3)
    record_check(site_id)
    data = poll(user_client, site_id, cursor)
    checks = [e for e in data["events"] if e["kind"] == "check"]
    assert len(checks) == 2 and checks[0]["at"] <= checks[1]["at"]  # en orden de llegada
    assert checks[-1]["ok"] and checks[-1]["status"] == 200 and checks[-1]["ms"] == 210
    assert data["stats"]["checks_today"] >= 1 and data["stats"]["uptime_label"] == "100 %"
    assert data["stats"]["calm_since"] is not None


def test_watching_live_speeds_up_the_checks_only_while_watching(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    record_check(site_id, minutes_ago=1)
    with SessionLocal() as db:
        assert site_id not in {s.id for s in monitor.due_sites(db, utcnow(), limit=10_000)}
    poll(user_client, site_id, {"a": 0, "c": 0})  # el dueño abre el Centro en vivo
    with SessionLocal() as db:
        assert site_id in {s.id for s in monitor.due_sites(db, utcnow(), limit=10_000)}
        later = utcnow() + monitor.LIVE_WINDOW + timedelta(seconds=5)  # cerró la pestaña
        site = db.get(Site, site_id)
        assert site is not None
        site.monitor_checked_at = later - timedelta(seconds=40)
        db.commit()
        assert site_id not in {s.id for s in monitor.due_sites(db, later, limit=10_000)}


def test_attack_text_cannot_break_out_of_the_page(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    key = create_key(user_client, site_id)
    evil = attack("evtlive0666")
    evil["path"] = "/x</script><script>alert(1)</script>"
    user_client.post("/api/v1/agent/report", json=report_payload(evil), headers={"Authorization": f"Bearer {key}"})
    html = user_client.get(f"/panel/sitios/{site_id}").text
    assert "<script>alert(1)" not in html
    assert any("alert(1)" in e["path"] for e in live_data(html)["feed"])  # se muestra, pero como texto


def test_only_the_owner_sees_the_live_center(verified_site) -> None:
    site_id, _ = verified_site
    with TestClient(app, headers={"user-agent": BROWSER_UA}) as intruder:
        signup(intruder)
        assert intruder.get(f"/panel/sitios/{site_id}/en-vivo.json").status_code == 404


def test_unconfirmed_sites_are_live_but_never_checked_faster(user_client: TestClient) -> None:
    response = user_client.post("/panel/sitios", data={"domain": f"sinverificar-{time.time_ns()}.com"}, follow_redirects=False)
    site_id = int(response.headers["location"].rsplit("/", 1)[1])
    record_check(site_id, minutes_ago=1)
    data = poll(user_client, site_id, {"a": 0, "c": 0})
    assert [e["kind"] for e in data["events"]] == ["check"]
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        assert site is not None and site.live_until is None  # una web ajena nunca se revisa cada 30 s
        assert site_id not in {s.id for s in monitor.due_sites(db, utcnow(), limit=10_000)}


def test_the_live_center_has_a_polling_limit(user_client: TestClient, verified_site) -> None:
    from app.web import limiter

    site_id, _ = verified_site
    for _ in range(120):
        limiter.allow(f"live:{site_id}", limit=120, window_seconds=60)
    response = user_client.get(f"/panel/sitios/{site_id}/en-vivo.json")
    assert response.status_code == 429 and response.headers["retry-after"] == "10"


def test_bad_cursors_are_rejected(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    assert user_client.get(f"/panel/sitios/{site_id}/en-vivo.json", params={"a": -1}).status_code == 422


def test_free_plan_history_limit_applies_to_the_live_feed(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    key = create_key(user_client, site_id)
    old = attack("evtlive0old")
    old["timestamp"] = time.time() - 6 * 86400
    user_client.post("/api/v1/agent/report", json=report_payload(old), headers={"Authorization": f"Bearer {key}"})
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        assert site is not None
        assert live.snapshot(db, site, utcnow(), history_days=7)["feed"]
        assert live.snapshot(db, site, utcnow(), history_days=1)["feed"] == []


# ------------------------------------------------ Defensa en tiempo real (combates)
def send(client: TestClient, key: str, *events: dict) -> None:
    response = client.post("/api/v1/agent/report", json=report_payload(*events), headers={"Authorization": f"Bearer {key}"})
    assert response.status_code == 202, response.text


def test_without_attacks_there_is_no_combat(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    html = user_client.get(f"/panel/sitios/{site_id}").text
    data = live_data(html)
    assert data["engagements"] == [] and data["retreat_s"] == live.RETREAT_SECONDS
    assert "data-defense hidden" in html  # la consola solo aparece con un ataque real
    assert poll(user_client, site_id, data["cursor"])["engagements"] == []


def test_a_real_attack_opens_a_combat_explained_step_by_step(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    key = create_key(user_client, site_id)
    send(user_client, key, attack("evtfight001"), attack("evtfight002"), attack("evtfight003", "traversal"))

    [fight] = poll(user_client, site_id, {"a": 0, "c": 0})["engagements"]
    assert fight["ip"] == "203.0.113.9" and fight["angle"] == live.ip_angle("203.0.113.9")
    assert fight["label"] == "Inyección SQL" and fight["severity_label"] == "Crítico"  # el tipo que más usó
    assert "base de datos" in fight["what"] and "corta la petición" in fight["how"]
    assert fight["count"] == 3 and fight["blocked"] == 3 and fight["mode"] == "block"
    steps = fight["steps"]
    assert steps["detect"]["state"] == "done" and "también probó Robo de archivos" in steps["detect"]["text"]
    assert steps["block"]["state"] == "done"
    assert steps["block"]["text"] == "3 intentos rechazados · acceso denegado (403). Ninguno llegó a tu web."
    assert steps["ban"]["state"] == "pending" and not fight["ban"]["active"]  # aún no hay prueba de expulsión


def test_the_ban_is_shown_only_when_the_agent_really_bans_the_ip(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    key = create_key(user_client, site_id)
    banning = attack("evtban0001")
    banning["rules"] = ["sqli-tautology", "ip-ban-900s"]  # el agente lo marca al expulsar
    send(user_client, key, attack("evtban0000"), banning)
    [fight] = poll(user_client, site_id, {"a": 0, "c": 0})["engagements"]
    assert fight["ban"] == {"active": True, "network": False, "length": "15 min"}
    assert fight["steps"]["ban"] == {
        "state": "done",
        "title": "IP expulsada",
        "text": "Su IP quedó bloqueada 15 min: todo lo que mande se rechaza al instante.",
    }

    # Con un agente anterior, la prueba es que la IP vuelva y se rechace por estar expulsada.
    returning = attack("evtban0002", "banned", ip="198.51.100.4")
    send(user_client, key, attack("evtban0003", ip="198.51.100.4"), returning)
    fights = {f["ip"]: f for f in poll(user_client, site_id, {"a": 0, "c": 0})["engagements"]}
    assert fights["198.51.100.4"]["ban"]["active"] and fights["198.51.100.4"]["label"] == "Inyección SQL"


def test_each_attacker_is_its_own_combat_and_old_ones_are_over(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    key = create_key(user_client, site_id)
    old = attack("evtold0001", ip="192.0.2.50")
    old["timestamp"] = time.time() - 10 * 60  # se rindió hace rato
    earlier = attack("evtgap0001", ip="192.0.2.60")
    earlier["timestamp"] = time.time() - 5 * 60  # otro combate de la misma IP, antes de una pausa
    send(user_client, key, old, earlier, attack("evtgap0002", ip="192.0.2.60"), attack("evtnew0001", "scanner", ip="192.0.2.70"))

    fights = {f["ip"]: f for f in poll(user_client, site_id, {"a": 0, "c": 0})["engagements"]}
    assert set(fights) == {"192.0.2.60", "192.0.2.70"}
    assert fights["192.0.2.60"]["count"] == 1  # solo cuenta el combate actual
    assert fights["192.0.2.70"]["label"] == "Robot de ataque"


def test_monitor_mode_never_claims_a_block(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    key = create_key(user_client, site_id)
    seen = attack("evtmon0001")
    seen["action"], seen["status"] = "monitor", 200
    send(user_client, key, seen)
    [fight] = poll(user_client, site_id, {"a": 0, "c": 0})["engagements"]
    assert fight["mode"] == "monitor" and fight["blocked"] == 0
    assert fight["steps"]["block"]["state"] == "warn" and "no se bloqueó" in fight["steps"]["block"]["text"]
    assert fight["steps"]["ban"]["state"] == "off"


def test_a_combat_in_progress_is_in_the_page_from_the_start(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    key = create_key(user_client, site_id)
    evil = attack("evtfight666")
    evil["path"] = "/x</script><script>alert(1)</script>"
    send(user_client, key, evil)
    html = user_client.get(f"/panel/sitios/{site_id}").text
    assert "<script>alert(1)" not in html
    [fight] = live_data(html)["engagements"]
    assert "alert(1)" in fight["path"]  # se muestra, pero como texto


def test_verifying_opens_the_activation_animation(user_client: TestClient, monkeypatch) -> None:
    import app.services.sites as sites_service

    response = user_client.post("/panel/sitios", data={"domain": f"activar-{time.time_ns()}.com"}, follow_redirects=False)
    site_id = int(response.headers["location"].rsplit("/", 1)[1])
    page = user_client.get(f"/panel/sitios/{site_id}/confirmar").text
    assert f'data-verify-next="/panel/sitios/{site_id}?activada=1"' in page
    monkeypatch.setattr(sites_service, "verify_any", lambda *a, **k: "meta")
    done = user_client.post(f"/panel/sitios/{site_id}/verificar", follow_redirects=False)
    assert done.headers["location"] == f"/panel/sitios/{site_id}?activada=1"
    assert "Protección activada" in user_client.get(done.headers["location"]).text
