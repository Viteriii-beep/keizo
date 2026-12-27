"""Pagos con Recurrente y privilegios reales del plan Pro."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import app.services.billing as billing
from app.db import SessionLocal, utcnow
from app.models import AttackEvent, CheckoutSession, Payment, User

from .conftest import WEBHOOK_SECRET, signup, unique_domain

ADMIN = ("admin", "clave-de-prueba")


class FakeRecurrente:
    """Simula la API de Recurrente (sin red ni dinero real)."""

    def __init__(self) -> None:
        self.checkouts: dict[str, dict] = {}
        self.cancelled: list[str] = []

    def create_checkout(self, *, user_id: int, success_url: str, cancel_url: str) -> dict:
        checkout_id = f"ch_{uuid.uuid4().hex[:12]}"
        self.checkouts[checkout_id] = {
            "id": checkout_id,
            "status": "unpaid",
            "metadata": {"kaizo_user_id": str(user_id)},
            "total_in_cents": 500,
            "currency": "USD",
        }
        return {"id": checkout_id, "checkout_url": f"https://app.recurrente.com/checkout-session/{checkout_id}"}

    def get_checkout(self, checkout_id: str) -> dict:
        return self.checkouts[checkout_id]

    def cancel_subscription(self, subscription_id: str) -> dict:
        self.cancelled.append(subscription_id)
        return {"id": subscription_id, "status": "cancelled"}

    def pay(self, checkout_id: str, intent_id: str | None = None, subscription_id: str = "su_test0001") -> None:
        intent_id = intent_id or f"in_{uuid.uuid4().hex[:12]}"
        self.checkouts[checkout_id].update(
            status="paid",
            latest_intent={"id": intent_id},
            payment={"paymentable": {"type": "Subscription", "id": subscription_id}},
        )


@pytest.fixture
def recurrente(monkeypatch) -> FakeRecurrente:
    fake = FakeRecurrente()
    monkeypatch.setattr(billing, "get_client", lambda: fake)
    return fake


def signed_headers(body: bytes, message_id: str, timestamp: float | None = None) -> dict[str, str]:
    ts = str(int(timestamp if timestamp is not None else time.time()))
    key = base64.b64decode(WEBHOOK_SECRET.removeprefix("whsec_"))
    signature = base64.b64encode(hmac.new(key, f"{message_id}.{ts}.".encode() + body, hashlib.sha256).digest()).decode()
    return {"svix-id": message_id, "svix-timestamp": ts, "svix-signature": f"v1,{signature}", "content-type": "application/json"}


def send_webhook(client: TestClient, event: dict, message_id: str) -> dict:
    body = json.dumps(event).encode()
    response = client.post("/api/v1/pagos/recurrente", content=body, headers=signed_headers(body, message_id))
    assert response.status_code == 200, response.text
    return response.json()


def get_user(email: str) -> User:
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        return user


def end_trial(email: str) -> None:
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        user.trial_until = utcnow() - timedelta(minutes=1)
        db.commit()


def make_pro(email: str, days: int = 30) -> None:
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        user.pro_until = utcnow() + timedelta(days=days)
        db.commit()


def start_checkout(client: TestClient) -> str:
    response = client.post("/pago/checkout", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"].startswith("https://app.recurrente.com/")
    return response.headers["location"].rsplit("/", 1)[1]


# ---------------------------------------------------------------- Precios
def test_pricing_page_shows_real_plans(browser: TestClient) -> None:
    page = browser.get("/precios")
    assert page.status_code == 200
    assert '<span class="price-amount">5</span>' in page.text
    assert "10 sitios" in page.text and "90 días" in page.text
    assert "Probar 3 días gratis" in page.text


# --------------------------------------------------------------- Checkout
def test_checkout_sends_the_user_to_recurrente(browser: TestClient, recurrente: FakeRecurrente) -> None:
    email = signup(browser)
    checkout_id = start_checkout(browser)
    with SessionLocal() as db:
        stored = db.get(CheckoutSession, checkout_id)
    assert stored is not None and stored.user_id == get_user(email).id


def test_checkout_when_payments_are_not_configured(user_client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(billing, "get_client", lambda: None)
    response = user_client.post("/pago/checkout")
    assert response.status_code == 503
    assert "todavía no están activados" in response.text


def test_success_page_confirms_the_payment_with_recurrente(browser: TestClient, recurrente: FakeRecurrente) -> None:
    email = signup(browser)
    recurrente.pay(start_checkout(browser))
    page = browser.get("/pago/exito")
    assert "Bienvenido a Pro" in page.text
    user = get_user(email)
    assert user.pro_until is not None and user.pro_until > utcnow() + timedelta(days=30)
    assert user.subscription_id == "su_test0001"
    assert "Activo · se renueva" in browser.get("/cuenta/plan").text


def test_success_page_never_trusts_the_redirect_alone(browser: TestClient, recurrente: FakeRecurrente) -> None:
    email = signup(browser)
    start_checkout(browser)  # no se pagó
    assert "Estamos confirmando tu pago" in browser.get("/pago/exito").text
    assert get_user(email).pro_until is None


# --------------------------------------------------------------- Webhooks
def test_webhook_activates_pro_once_even_with_retries(browser: TestClient, recurrente: FakeRecurrente) -> None:
    email = signup(browser)
    checkout_id = start_checkout(browser)
    event = {
        "event_type": "intent.succeeded",
        "id": "in_hook0001",
        "amount_in_cents": 500,
        "currency": "USD",
        "customer_id": "cus_hook01",
        "checkout": {"id": checkout_id, "status": "paid"},
    }
    assert send_webhook(browser, event, "msg_hook_1")["result"] == "pago registrado"
    first_until = get_user(email).pro_until
    assert send_webhook(browser, event, "msg_hook_1")["result"] == "duplicado"  # reintento idéntico
    assert send_webhook(browser, event, "msg_hook_2")["result"] == "pago ya registrado"  # mismo cobro, otro aviso
    assert get_user(email).pro_until == first_until
    with SessionLocal() as db:
        assert db.scalar(select(Payment).where(Payment.intent_id == "in_hook0001")) is not None


def test_monthly_renewal_extends_the_plan(browser: TestClient, recurrente: FakeRecurrente) -> None:
    email = signup(browser)
    checkout_id = start_checkout(browser)
    first = {
        "event_type": "intent.succeeded",
        "id": "in_renew01",
        "amount_in_cents": 500,
        "currency": "USD",
        "customer_id": "cus_renew1",
        "checkout": {"id": checkout_id},
    }
    send_webhook(browser, first, "msg_renew_1")
    after_first = get_user(email).pro_until
    renewal = {
        "event_type": "intent.succeeded",
        "id": "in_renew02",
        "amount_in_cents": 500,
        "currency": "USD",
        "customer": {"id": "cus_renew1", "email": email},
    }
    send_webhook(browser, renewal, "msg_renew_2")
    after_second = get_user(email).pro_until
    assert after_first and after_second and (after_second - after_first).days == 31


def test_wrong_amount_never_grants_pro(browser: TestClient, recurrente: FakeRecurrente) -> None:
    email = signup(browser)
    checkout_id = start_checkout(browser)
    event = {
        "event_type": "intent.succeeded",
        "id": "in_cheap01",
        "amount_in_cents": 100,
        "currency": "USD",
        "checkout": {"id": checkout_id},
    }
    send_webhook(browser, event, "msg_cheap_1")
    assert get_user(email).pro_until is None


@pytest.mark.parametrize("problem", ["bad_signature", "old_timestamp", "missing_headers"])
def test_webhook_rejects_forged_notifications(browser: TestClient, problem: str) -> None:
    body = json.dumps({"event_type": "intent.succeeded", "id": "in_forged", "amount_in_cents": 500, "currency": "USD"}).encode()
    headers = signed_headers(body, "msg_forged", time.time() - 3600 if problem == "old_timestamp" else None)
    if problem == "bad_signature":
        headers["svix-signature"] = "v1,ZmFsc2E="
    if problem == "missing_headers":
        headers = {"content-type": "application/json"}
    response = browser.post("/api/v1/pagos/recurrente", content=body, headers=headers)
    assert response.status_code == 400


def test_cancel_stops_charges_but_keeps_paid_time(browser: TestClient, recurrente: FakeRecurrente) -> None:
    email = signup(browser)
    recurrente.pay(start_checkout(browser), subscription_id="su_cancel1")
    browser.get("/pago/exito")
    browser.post("/cuenta/plan/cancelar")
    assert recurrente.cancelled == ["su_cancel1"]
    user = get_user(email)
    assert user.subscription_status == "cancelled"
    assert user.pro_until is not None and user.pro_until > utcnow()
    assert "Cancelado · activo hasta" in browser.get("/cuenta/plan").text


def test_subscription_cancel_webhook_updates_status(browser: TestClient, recurrente: FakeRecurrente) -> None:
    email = signup(browser)
    recurrente.pay(start_checkout(browser), subscription_id="su_hookcancel")
    browser.get("/pago/exito")
    send_webhook(browser, {"event_type": "subscription.cancel", "id": "su_hookcancel"}, "msg_sub_cancel")
    assert get_user(email).subscription_status == "cancelled"


# ------------------------------------------------------- Privilegios Pro
def test_free_plan_allows_one_site_and_pro_unlocks_more(browser: TestClient) -> None:
    email = signup(browser)
    end_trial(email)
    assert browser.post("/panel/sitios", data={"domain": unique_domain()}, follow_redirects=False).status_code == 303
    blocked = browser.post("/panel/sitios", data={"domain": unique_domain()})
    assert blocked.status_code == 400 and "El plan Gratis incluye 1 sitio" in blocked.text
    make_pro(email)
    assert browser.post("/panel/sitios", data={"domain": unique_domain()}, follow_redirects=False).status_code == 303


def _add_event(site_id: int, uid: str, days_ago: int, snippet: str = "1' or '1'='1") -> None:
    with SessionLocal() as db:
        db.add(
            AttackEvent(
                site_id=site_id,
                event_uid=uid,
                occurred_at=utcnow() - timedelta(days=days_ago),
                action="block",
                status=403,
                client_ip="203.0.113.7",
                method="GET",
                path=f"/ruta-{uid}",
                score=10,
                categories="sqli",
                rules="sqli-tautology",
                snippet=snippet,
                user_agent="Mozilla/5.0",
            )
        )
        db.commit()


def _verified_site(client: TestClient, monkeypatch) -> int:
    import app.services.sites as sites_service

    monkeypatch.setattr(sites_service, "verify_any", lambda *a, **k: "dns")
    response = client.post("/panel/sitios", data={"domain": unique_domain()}, follow_redirects=False)
    site_id = int(response.headers["location"].rsplit("/", 1)[1])
    client.post(f"/panel/sitios/{site_id}/verificar", data={"method": "dns"})
    return site_id


def test_attack_history_depends_on_the_plan(browser: TestClient, monkeypatch) -> None:
    email = signup(browser)
    end_trial(email)
    site_id = _verified_site(browser, monkeypatch)
    _add_event(site_id, "hist-reciente", days_ago=1)
    _add_event(site_id, "hist-antiguo", days_ago=20)
    free_page = browser.get(f"/panel/sitios/{site_id}").text
    assert "/ruta-hist-reciente" in free_page and "/ruta-hist-antiguo" not in free_page
    assert "Historial de 3 días" in free_page
    make_pro(email)
    pro_page = browser.get(f"/panel/sitios/{site_id}").text
    assert "/ruta-hist-antiguo" in pro_page and "Historial de 90 días" in pro_page


def test_csv_export_is_pro_only_and_protected_against_formulas(browser: TestClient, monkeypatch) -> None:
    email = signup(browser)
    end_trial(email)
    site_id = _verified_site(browser, monkeypatch)
    _add_event(site_id, "csv-formula", days_ago=1, snippet='=HYPERLINK("http://evil")')

    free = browser.get(f"/panel/sitios/{site_id}/ataques.csv")
    assert free.status_code == 403 and "Función del plan Pro" in free.text

    make_pro(email)
    export = browser.get(f"/panel/sitios/{site_id}/ataques.csv")
    assert export.status_code == 200
    assert export.headers["content-type"].startswith("text/csv")
    assert "fecha_utc,accion,categorias" in export.text
    assert "'=HYPERLINK" in export.text  # la fórmula queda neutralizada


def test_admin_sees_real_revenue(browser: TestClient, recurrente: FakeRecurrente) -> None:
    signup(browser)
    recurrente.pay(start_checkout(browser), intent_id="in_revenue01")
    browser.get("/pago/exito")
    with TestClient(browser.app, headers={"user-agent": "Mozilla/5.0 (Macintosh)"}) as admin:
        page = admin.get("/admin", auth=ADMIN)
    assert "Ingresos del mes" in page.text and "Suscriptores Pro" in page.text
