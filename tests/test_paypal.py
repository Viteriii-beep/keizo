"""Pagos con PayPal: Pro se activa SOLO con un cobro completado que PayPal confirma por su API."""

from __future__ import annotations

import dataclasses
import json
import re
import uuid
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

import app.config as config
import app.routes.billing as billing_routes
import app.services.paypal as paypal
import app.web as web
from app.db import SessionLocal, utcnow
from app.models import CheckoutSession, Payment, User

from .conftest import signup

SUBS = re.compile(r"^/v1/billing/subscriptions/(I-[A-Z0-9]+)(/transactions|/cancel)?$")


class FakePayPal:
    """Simula la API REST de PayPal (sin red ni dinero real). La usa el cliente real de Keizo."""

    def __init__(self) -> None:
        self.subscriptions: dict[str, dict] = {}
        self.transactions: dict[str, list[dict]] = {}
        self.cancelled: list[str] = []
        self.token_calls = 0
        self.verify_bodies: list[bytes] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v1/oauth2/token":
            self.token_calls += 1
            assert request.headers["authorization"].startswith("Basic ")
            return httpx.Response(200, json={"access_token": "A21-prueba", "expires_in": 32400})
        if request.headers.get("authorization") != "Bearer A21-prueba":
            return httpx.Response(401, json={"error": "invalid_token"})
        if path == "/v1/billing/subscriptions" and request.method == "POST":
            body = json.loads(request.content)
            sub_id = f"I-{uuid.uuid4().hex[:12].upper()}"
            self.subscriptions[sub_id] = {
                "id": sub_id,
                "status": "APPROVAL_PENDING",
                "plan_id": body["plan_id"],
                "custom_id": body["custom_id"],
                "create_time": "2026-12-15T10:00:00Z",
            }
            self.transactions[sub_id] = []
            links = [
                {"rel": "approve", "href": f"https://www.sandbox.paypal.com/webapps/billing/subscriptions?ba_token=BA-{sub_id}"}
            ]
            return httpx.Response(201, json={**self.subscriptions[sub_id], "links": links})
        if path == "/v1/notifications/verify-webhook-signature":
            self.verify_bodies.append(request.content)
            ok = json.loads(request.content)["transmission_sig"] == "firma-valida"
            return httpx.Response(200, json={"verification_status": "SUCCESS" if ok else "FAILURE"})
        match = SUBS.match(path)
        if match and match.group(1) in self.subscriptions:
            sub_id, action = match.group(1), match.group(2)
            if action == "/transactions":
                assert "start_time" in request.url.params and "end_time" in request.url.params
                return httpx.Response(200, json={"transactions": self.transactions[sub_id]})
            if action == "/cancel":
                self.cancelled.append(sub_id)
                self.subscriptions[sub_id]["status"] = "CANCELLED"
                return httpx.Response(204)
            return httpx.Response(200, json=self.subscriptions[sub_id])
        return httpx.Response(404, json={"name": "RESOURCE_NOT_FOUND"})

    def pay(self, sub_id: str, value: str = "5.00", currency: str = "USD", status: str = "COMPLETED") -> str:
        self.subscriptions[sub_id]["status"] = "ACTIVE"
        tx_id = f"TX{uuid.uuid4().hex[:10].upper()}"
        self.transactions[sub_id].append(
            {
                "id": tx_id,
                "status": status,
                "amount_with_breakdown": {"gross_amount": {"currency_code": currency, "value": value}},
                "time": "2026-12-15T10:01:00Z",
            }
        )
        return tx_id


@pytest.fixture
def fake_paypal(monkeypatch) -> FakePayPal:
    """Activa PayPal como pasarela, conectado a la API simulada."""
    fake = FakePayPal()
    patched = dataclasses.replace(
        config.settings,
        paypal_client_id="cliente-prueba",
        paypal_client_secret="secreto-prueba",
        paypal_plan_id="P-PRUEBA",
        paypal_webhook_id="WH-PRUEBA",
    )
    for module in (paypal, billing_routes, web):
        monkeypatch.setattr(module, "settings", patched)
    client = paypal.PayPalClient("cliente-prueba", "secreto-prueba", "sandbox", transport=httpx.MockTransport(fake.handle))
    monkeypatch.setattr(paypal, "_client", client)
    return fake


def get_user(email: str) -> User:
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        return user


def start(client: TestClient) -> str:
    """El usuario toca "Activar Pro": devuelve el id de la suscripción creada en PayPal."""
    response = client.post("/pago/checkout", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"].startswith("https://www.sandbox.paypal.com/")
    return response.headers["location"].rsplit("BA-", 1)[1]


def send_event(client: TestClient, event: dict, signature: str = "firma-valida") -> httpx.Response:
    headers = {
        "paypal-auth-algo": "SHA256withRSA",
        "paypal-cert-url": "https://api.sandbox.paypal.com/v1/notifications/certs/CERT-prueba",
        "paypal-transmission-id": str(uuid.uuid4()),
        "paypal-transmission-sig": signature,
        "paypal-transmission-time": "2026-12-15T10:02:00Z",
        "content-type": "application/json",
    }
    return client.post("/api/v1/pagos/paypal", content=json.dumps(event), headers=headers)


# ------------------------------------------------------------- Checkout
def test_activar_pro_creates_a_paypal_subscription(browser: TestClient, fake_paypal: FakePayPal) -> None:
    email = signup(browser)
    nav = browser.get("/panel").text.split("</header>")[0]
    assert 'class="btn btn-sm nav-upgrade" href="/precios"' in nav  # "Activar Pro" abre Precios
    pricing = browser.get("/precios").text
    checkout = pricing.split('id="pagar"', 1)[1].split("</form>", 1)[0]
    assert 'action="/pago/checkout"' in checkout and "Suscribirme a Pro" in checkout  # y de ahí, directo a PayPal
    assert "Total hoy" not in pricing and "Pagas en la página segura" not in pricing
    sub_id = start(browser)
    sub = fake_paypal.subscriptions[sub_id]
    assert sub["plan_id"] == "P-PRUEBA" and sub["custom_id"] == str(get_user(email).id)
    with SessionLocal() as db:
        assert db.get(CheckoutSession, sub_id).user_id == get_user(email).id


def test_returning_without_paying_gives_nothing(browser: TestClient, fake_paypal: FakePayPal) -> None:
    email = signup(browser)
    sub_id = start(browser)
    page = browser.get(f"/pago/exito?subscription_id={sub_id}").text
    assert "Estamos confirmando tu pago" in page
    assert get_user(email).pro_until is None


def test_a_completed_payment_grants_real_pro(browser: TestClient, fake_paypal: FakePayPal) -> None:
    email = signup(browser)
    sub_id = start(browser)
    tx_id = fake_paypal.pay(sub_id)
    assert "¡Bienvenido a Pro!" in browser.get(f"/pago/exito?subscription_id={sub_id}").text
    user = get_user(email)
    assert user.pro_until is not None and user.pro_until - utcnow() > timedelta(days=30)
    assert (user.billing_provider, user.subscription_id, user.subscription_status) == ("paypal", sub_id, "active")
    browser.get(f"/pago/exito?subscription_id={sub_id}")  # volver a la página no cobra ni suma dos veces
    with SessionLocal() as db:
        payments = db.scalars(select(Payment).where(Payment.user_id == user.id)).all()
    assert [(p.intent_id, p.provider, p.amount_in_cents, p.currency) for p in payments] == [(tx_id, "paypal_sandbox", 500, "USD")]
    assert get_user(email).pro_until == user.pro_until
    assert "Ya eres Pro" in browser.get("/precios").text


def test_nobody_can_claim_someone_elses_payment(fake_paypal: FakePayPal) -> None:
    from app.main import app

    with TestClient(app) as owner, TestClient(app) as intruder:
        signup(owner)
        sub_id = start(owner)
        fake_paypal.pay(sub_id)
        intruder_email = signup(intruder)
        intruder.get(f"/pago/exito?subscription_id={sub_id}")
        assert get_user(intruder_email).pro_until is None


@pytest.mark.parametrize(("value", "currency"), [("1.00", "USD"), ("5.00", "EUR")])
def test_wrong_amount_or_currency_is_ignored(browser: TestClient, fake_paypal: FakePayPal, value: str, currency: str) -> None:
    email = signup(browser)
    sub_id = start(browser)
    fake_paypal.pay(sub_id, value=value, currency=currency)
    browser.get(f"/pago/exito?subscription_id={sub_id}")
    assert get_user(email).pro_until is None


def test_pending_payment_is_not_counted(browser: TestClient, fake_paypal: FakePayPal) -> None:
    email = signup(browser)
    sub_id = start(browser)
    fake_paypal.pay(sub_id, status="PENDING")
    browser.get(f"/pago/exito?subscription_id={sub_id}")
    assert get_user(email).pro_until is None


# ------------------------------------------------------------- Webhooks
def test_webhook_with_a_bad_signature_is_rejected(browser: TestClient, fake_paypal: FakePayPal) -> None:
    signup(browser)
    sub_id = start(browser)
    fake_paypal.pay(sub_id)
    event = {"id": f"WH-{uuid.uuid4().hex}", "event_type": "PAYMENT.SALE.COMPLETED", "resource": {"billing_agreement_id": sub_id}}
    assert send_event(browser, event, signature="falsa").status_code == 400
    assert send_event(browser, {"no": "es un aviso"}).status_code == 400


def test_webhook_sends_the_exact_body_to_paypal_for_verification(browser: TestClient, fake_paypal: FakePayPal) -> None:
    raw = '{"id": "WH-crudo-1",  "event_type": "PING", "resource": {}}'
    browser.post(
        "/api/v1/pagos/paypal",
        content=raw,
        headers={
            "paypal-auth-algo": "a",
            "paypal-cert-url": "b",
            "paypal-transmission-id": "c",
            "paypal-transmission-sig": "firma-valida",
            "paypal-transmission-time": "d",
        },
    )
    assert fake_paypal.verify_bodies[-1].endswith(b'"webhook_event": ' + raw.encode() + b"}")


def test_monthly_renewal_arrives_by_webhook_once(browser: TestClient, fake_paypal: FakePayPal) -> None:
    email = signup(browser)
    sub_id = start(browser)
    fake_paypal.pay(sub_id)
    browser.get(f"/pago/exito?subscription_id={sub_id}")
    first = get_user(email).pro_until
    fake_paypal.pay(sub_id)  # el mes siguiente
    event = {"id": f"WH-{uuid.uuid4().hex}", "event_type": "PAYMENT.SALE.COMPLETED", "resource": {"billing_agreement_id": sub_id}}
    assert send_event(browser, event).json()["result"] == "sincronizado"
    assert send_event(browser, event).json()["result"] == "duplicado"
    assert get_user(email).pro_until - first == timedelta(days=31)


def test_webhook_content_alone_never_grants_pro(browser: TestClient, fake_paypal: FakePayPal) -> None:
    """Aunque un aviso diga "pagado", Keizo pregunta a PayPal; si no hay cobro, no hay Pro."""
    email = signup(browser)
    sub_id = start(browser)
    event = {
        "id": f"WH-{uuid.uuid4().hex}",
        "event_type": "PAYMENT.SALE.COMPLETED",
        "resource": {"billing_agreement_id": sub_id, "amount": {"total": "5.00", "currency": "USD"}, "state": "completed"},
    }
    assert send_event(browser, event).status_code == 200
    assert get_user(email).pro_until is None


def test_a_refund_takes_the_month_back(browser: TestClient, fake_paypal: FakePayPal) -> None:
    email = signup(browser)
    sub_id = start(browser)
    tx_id = fake_paypal.pay(sub_id)
    browser.get(f"/pago/exito?subscription_id={sub_id}")
    assert get_user(email).pro_until > utcnow() + timedelta(days=30)
    fake_paypal.transactions[sub_id][0]["status"] = "REFUNDED"
    event = {"id": f"WH-{uuid.uuid4().hex}", "event_type": "PAYMENT.SALE.REFUNDED", "resource": {"sale_id": tx_id}}
    assert send_event(browser, event).json()["result"] == "pago revertido"
    assert get_user(email).pro_until <= utcnow() + timedelta(minutes=1)
    browser.get(f"/pago/exito?subscription_id={sub_id}")  # volver a sincronizar no lo devuelve
    assert get_user(email).pro_until <= utcnow() + timedelta(minutes=1)
    with SessionLocal() as db:
        assert db.scalar(select(Payment.refunded_at).where(Payment.intent_id == tx_id)) is not None


# ------------------------------------------------ Cancelar y renovar
def test_cancel_stops_paypal_and_keeps_what_was_paid(browser: TestClient, fake_paypal: FakePayPal) -> None:
    email = signup(browser)
    sub_id = start(browser)
    fake_paypal.pay(sub_id)
    browser.get(f"/pago/exito?subscription_id={sub_id}")
    assert browser.post("/cuenta/plan/cancelar", follow_redirects=False).status_code == 303
    assert fake_paypal.cancelled == [sub_id]
    user = get_user(email)
    assert user.subscription_status == "cancelled" and user.pro_until > utcnow() + timedelta(days=30)
    assert "Cancelado · activo hasta el" in browser.get("/cuenta/plan").text


def test_renewals_are_checked_even_without_webhooks(browser: TestClient, fake_paypal: FakePayPal) -> None:
    email = signup(browser)
    sub_id = start(browser)
    fake_paypal.pay(sub_id)
    browser.get(f"/pago/exito?subscription_id={sub_id}")
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        user.pro_until = utcnow() + timedelta(hours=20)  # vence mañana
        db.commit()
        fake_paypal.pay(sub_id)  # PayPal ya cobró la renovación
        assert paypal.sync_due(db) >= 1
    assert get_user(email).pro_until > utcnow() + timedelta(days=31)


def test_access_token_is_reused(browser: TestClient, fake_paypal: FakePayPal) -> None:
    signup(browser)
    for _ in range(3):
        start(browser)
    assert fake_paypal.token_calls == 1


# ------------------------------------------------------------ Pantallas
def test_pricing_page_shows_paypal_and_our_logo(browser: TestClient, fake_paypal: FakePayPal) -> None:
    page = browser.get("/precios").text
    assert "Pago seguro con PayPal" in page and "El pago lo procesa PayPal" in page
    assert "Recurrente" not in page
    free_card = page.split('class="glass card price-card', 1)[1].split("</article>", 1)[0]
    assert "M9.85 8.4v7.2" in free_card and 'class="tile tile-gradient tile-lg"' in free_card  # marca de Keizo, nuestro estilo


def test_refunded_payments_are_not_revenue(browser: TestClient, fake_paypal: FakePayPal) -> None:
    with SessionLocal() as db:
        before = db.scalar(select(func.count()).select_from(Payment).where(Payment.refunded_at.is_(None)))
    test_a_refund_takes_the_month_back(browser, fake_paypal)
    with SessionLocal() as db:
        after = db.scalar(select(func.count()).select_from(Payment).where(Payment.refunded_at.is_(None)))
    assert after == before


def test_browser_may_follow_the_redirect_to_the_payment_page(browser: TestClient) -> None:
    """El navegador aplica form-action también a la redirección: sin esto, "Activar Pro" no llega a PayPal."""
    policy = browser.get("/precios").headers["content-security-policy"]
    form_action = next(part.split()[1:] for part in policy.split(";") if part.strip().startswith("form-action"))
    assert form_action == ["'self'", "https://www.paypal.com", "https://www.sandbox.paypal.com", "https://app.recurrente.com"]


def test_sandbox_payments_are_not_real_revenue(browser: TestClient, fake_paypal: FakePayPal) -> None:
    from app.services import metrics

    with SessionLocal() as db:
        before = metrics.dashboard(db)["cards"]["revenue_total_cents"]
    email = signup(browser)
    sub_id = start(browser)
    fake_paypal.pay(sub_id)
    browser.get(f"/pago/exito?subscription_id={sub_id}")
    assert get_user(email).billing_provider == "paypal"  # Pro activo de verdad en la prueba
    assert "Prueba" in browser.get("/cuenta/plan").text
    with SessionLocal() as db:
        assert metrics.dashboard(db)["cards"]["revenue_total_cents"] == before


def test_live_payments_count_as_revenue(browser: TestClient, fake_paypal: FakePayPal, monkeypatch) -> None:
    from app.services import metrics

    monkeypatch.setattr(paypal, "settings", dataclasses.replace(paypal.settings, paypal_mode="live"))
    with SessionLocal() as db:
        before = metrics.dashboard(db)["cards"]["revenue_total_cents"]
    signup(browser)
    sub_id = start(browser)
    fake_paypal.pay(sub_id)
    browser.get(f"/pago/exito?subscription_id={sub_id}")
    with SessionLocal() as db:
        assert metrics.dashboard(db)["cards"]["revenue_total_cents"] == before + 500


def test_subscribe_button_goes_straight_to_paypal(browser: TestClient, fake_paypal: FakePayPal) -> None:
    signup(browser)
    form = browser.get("/precios").text.split('id="pagar"', 1)[1].split("</form>", 1)[0]
    assert "data-once" in form and "data-loading" not in form  # sin "Abriendo…": va directo
    assert 'class="btn btn-block"' in form and "<svg" not in form  # nuestro estilo, sin ícono


def test_paypal_access_is_ready_before_the_first_click(fake_paypal: FakePayPal) -> None:
    client = paypal.get_client()
    assert client is not None
    client.warm_up()
    client.warm_up()
    assert fake_paypal.token_calls == 1
