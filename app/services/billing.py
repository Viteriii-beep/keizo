"""Cobros con Recurrente (pasarela de pagos de Guatemala).

Flujo:
1. El usuario pide pasarse a Pro → creamos un checkout recurrente mensual y lo enviamos a pagar.
2. Al volver, confirmamos el pago CONSULTANDO a Recurrente (la redirección sola no prueba nada).
3. Recurrente nos avisa por webhook de cada cobro (incluidas las renovaciones), cancelaciones y fallos.
   Cada aviso se verifica con su firma (Svix) y se procesa una sola vez.

Cada pago exitoso extiende el plan Pro un mes. Si un cobro falla o se cancela, el plan
termina solo al acabarse el tiempo ya pagado: el cliente nunca pierde lo que pagó.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import time
import uuid
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import settings
from ..db import utcnow
from ..models import CheckoutSession, Payment, User, WebhookEvent
from .plans import PRO

logger = logging.getLogger("kaizo.billing")

API_BASE = "https://app.recurrente.com/api"
PRO_PERIOD = timedelta(days=31)
SIGNATURE_TOLERANCE = 300  # segundos


class BillingError(Exception):
    """Error de cobro con un mensaje apto para mostrar."""


class RecurrenteClient:
    def __init__(self, secret_key: str, transport: httpx.BaseTransport | None = None) -> None:
        self._http = httpx.Client(
            base_url=API_BASE,
            headers={"X-SECRET-KEY": secret_key, "Content-Type": "application/json", "Accept": "application/json"},
            timeout=20.0,
            transport=transport,
        )

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        try:
            response = self._http.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise BillingError("No pudimos comunicarnos con la pasarela de pago. Intenta de nuevo.") from exc
        if response.status_code >= 400:
            logger.error("Recurrente respondió %s en %s %s: %s", response.status_code, method, path, response.text[:300])
            raise BillingError("La pasarela de pago rechazó la solicitud. Intenta de nuevo en unos minutos.")
        data = response.json()
        return data if isinstance(data, dict) else {}

    def create_checkout(self, *, user_id: int, success_url: str, cancel_url: str) -> dict[str, Any]:
        if settings.recurrente_price_id:
            items: list[dict[str, Any]] = [{"price_id": settings.recurrente_price_id, "quantity": 1}]
        else:
            items = [
                {
                    "name": f"{settings.app_name} Pro",
                    "amount_in_cents": PRO.price_cents,
                    "currency": "USD",
                    "charge_type": "recurring",
                    "billing_interval": "month",
                    "billing_interval_count": 1,
                    "quantity": 1,
                }
            ]
        body = {
            "items": items,
            "success_url": success_url,
            "cancel_url": cancel_url,
            # La metadata del checkout acompaña a la suscripción en renovaciones y cancelaciones.
            "metadata": {"kaizo_user_id": str(user_id)},
        }
        return self._request("POST", "/checkouts", json=body, headers={"Idempotency-Key": str(uuid.uuid4())})

    def get_checkout(self, checkout_id: str) -> dict[str, Any]:
        return self._request("GET", f"/checkouts/{checkout_id}")

    def cancel_subscription(self, subscription_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/subscriptions/{subscription_id}", json={})


def get_client() -> RecurrenteClient | None:
    """Cliente de Recurrente, o None si los pagos aún no están configurados."""
    if not settings.recurrente_secret_key:
        return None
    return RecurrenteClient(settings.recurrente_secret_key)


# ------------------------------------------------------------- Checkout
def start_checkout(db: Session, user: User) -> str:
    client = get_client()
    if client is None:
        raise BillingError("Los pagos todavía no están activados. Vuelve a intentarlo pronto.")
    checkout = client.create_checkout(
        user_id=user.id,
        success_url=f"{settings.public_url}/pago/exito",
        cancel_url=f"{settings.public_url}/precios",
    )
    checkout_id, checkout_url = checkout.get("id"), checkout.get("checkout_url")
    if not checkout_id or not checkout_url:
        raise BillingError("La pasarela de pago no devolvió un enlace de cobro.")
    db.add(CheckoutSession(id=str(checkout_id), user_id=user.id))
    db.commit()
    return str(checkout_url)


def confirm_latest_checkout(db: Session, user: User) -> bool:
    """Consulta a Recurrente el último checkout del usuario y activa Pro si está pagado."""
    client = get_client()
    pending = db.scalars(
        select(CheckoutSession).where(CheckoutSession.user_id == user.id).order_by(CheckoutSession.created_at.desc()).limit(1)
    ).first()
    if client is None or pending is None:
        return False
    data = client.get_checkout(pending.id)
    status = str(data.get("status", ""))
    pending.status = status or pending.status
    metadata = data.get("metadata") or {}
    if status != "paid" or str(metadata.get("kaizo_user_id")) != str(user.id):
        db.commit()
        return False
    intent = data.get("latest_intent")
    intent_id = intent.get("id") if isinstance(intent, dict) else intent
    _remember_subscription(user, data)
    if not intent_id:
        # Sin el id del cobro no podemos evitar contarlo dos veces: esperamos el aviso firmado.
        db.commit()
        return False
    record_payment(
        db,
        user,
        intent_id=str(intent_id),
        checkout_id=pending.id,
        amount_in_cents=int(data.get("total_in_cents") or 0),
        currency=str(data.get("currency") or ""),
    )
    return True


def _remember_subscription(user: User, checkout: Mapping[str, Any]) -> None:
    payment = checkout.get("payment") or {}
    paymentable = payment.get("paymentable") if isinstance(payment, dict) else None
    if isinstance(paymentable, dict) and paymentable.get("type") == "Subscription" and paymentable.get("id"):
        user.subscription_id = str(paymentable["id"])
        user.subscription_status = "active"


# --------------------------------------------------------------- Pagos
def record_payment(
    db: Session,
    user: User,
    *,
    intent_id: str,
    checkout_id: str | None,
    amount_in_cents: int,
    currency: str,
    provider: str = "recurrente",
    now: datetime | None = None,
) -> bool:
    """Registra un pago y extiende Pro un mes. Devuelve False si ese pago ya estaba registrado."""
    now = now or utcnow()
    if db.scalar(select(Payment.id).where(Payment.intent_id == intent_id)) is not None:
        db.commit()
        return False
    if currency.upper() != "USD" or amount_in_cents < PRO.price_cents:
        logger.warning("Pago %s ignorado: %s %s no corresponde al plan Pro", intent_id, amount_in_cents, currency)
        db.commit()
        return False
    db.add(
        Payment(
            user_id=user.id,
            provider=provider,
            intent_id=intent_id,
            checkout_id=checkout_id,
            amount_in_cents=amount_in_cents,
            currency=currency.upper(),
        )
    )
    base = user.pro_until if user.pro_until and user.pro_until > now else now
    user.pro_until = base + PRO_PERIOD
    user.subscription_status = "active"
    user.billing_provider = provider.removesuffix("_sandbox")  # el pago guarda si fue de prueba
    try:
        db.commit()
    except IntegrityError:  # el mismo pago llegó a la vez por dos caminos
        db.rollback()
        return False
    return True


def cancel_subscription(db: Session, user: User) -> None:
    """Detiene los cobros futuros. El plan sigue activo hasta el final del tiempo ya pagado."""
    if user.subscription_id:
        client = get_client()
        if client is None:
            raise BillingError("Los pagos no están configurados en este momento.")
        client.cancel_subscription(user.subscription_id)
    user.subscription_status = "cancelled"
    db.commit()


# ------------------------------------------------------------- Webhooks
def verify_signature(secret: str, headers: Mapping[str, str], body: bytes, now: float | None = None) -> None:
    """Verifica la firma Svix de un aviso de Recurrente. Lanza BillingError si no es auténtico."""
    msg_id = headers.get("svix-id", "")
    timestamp = headers.get("svix-timestamp", "")
    signatures = headers.get("svix-signature", "")
    if not (msg_id and timestamp and signatures):
        raise BillingError("Faltan las cabeceras de firma")
    try:
        sent_at = int(timestamp)
    except ValueError as exc:
        raise BillingError("Marca de tiempo inválida") from exc
    if abs((now or time.time()) - sent_at) > SIGNATURE_TOLERANCE:
        raise BillingError("Aviso vencido")
    key = base64.b64decode(secret.removeprefix("whsec_"))
    signed = f"{msg_id}.{timestamp}.".encode() + body
    expected = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    for candidate in signatures.split():
        version, _, value = candidate.partition(",")
        if version == "v1" and hmac.compare_digest(value, expected):
            return
    raise BillingError("Firma inválida")


def already_processed(db: Session, message_id: str, event_type: str) -> bool:
    if db.get(WebhookEvent, message_id) is not None:
        return True
    db.add(WebhookEvent(id=message_id[:100], event_type=event_type[:60]))
    db.commit()
    return False


def forget_event(db: Session, message_id: str) -> None:
    """Quita la marca de un aviso que no se pudo procesar, para que su reintento sí se procese."""
    event = db.get(WebhookEvent, message_id[:100])
    if event is not None:
        db.delete(event)
        db.commit()


def _find_user(db: Session, event: Mapping[str, Any]) -> User | None:
    metadata = event.get("metadata") or {}
    if isinstance(metadata, dict) and str(metadata.get("kaizo_user_id", "")).isdigit():
        user = db.get(User, int(metadata["kaizo_user_id"]))
        if user is not None:
            return user
    checkout = event.get("checkout") or {}
    if isinstance(checkout, dict) and checkout.get("id"):
        session = db.get(CheckoutSession, str(checkout["id"]))
        if session is not None:
            return db.get(User, session.user_id)
    customer = event.get("customer") or {}
    customer_id = event.get("customer_id") or (customer.get("id") if isinstance(customer, dict) else None)
    if customer_id:
        user = db.scalar(select(User).where(User.billing_customer_id == str(customer_id)))
        if user is not None:
            return user
    if event.get("event_type", "").startswith("subscription.") and event.get("id"):
        user = db.scalar(select(User).where(User.subscription_id == str(event["id"])))
        if user is not None:
            return user
    email = customer.get("email") if isinstance(customer, dict) else None
    if email:
        return db.scalar(select(User).where(User.email == str(email).strip().lower()))
    return None


def handle_event(db: Session, event: Mapping[str, Any]) -> str:
    """Aplica un aviso ya verificado. Devuelve una descripción breve de lo que se hizo."""
    event_type = str(event.get("event_type", ""))
    user = _find_user(db, event)
    if user is None:
        logger.warning("Aviso %s sin usuario asociado", event_type)
        return "ignorado: usuario desconocido"

    customer = event.get("customer") or {}
    customer_id = event.get("customer_id") or (customer.get("id") if isinstance(customer, dict) else None)
    if customer_id and not user.billing_customer_id:
        user.billing_customer_id = str(customer_id)

    if event_type == "intent.succeeded":
        checkout = event.get("checkout") or {}
        recorded = record_payment(
            db,
            user,
            intent_id=str(event.get("id")),
            checkout_id=str(checkout.get("id")) if isinstance(checkout, dict) and checkout.get("id") else None,
            amount_in_cents=int(event.get("amount_in_cents") or 0),
            currency=str(event.get("currency") or ""),
        )
        return "pago registrado" if recorded else "pago ya registrado"

    status_by_event = {
        "subscription.create": "active",
        "subscription.reactivate": "active",
        "subscription.unpause": "active",
        "subscription.past_due": "past_due",
        "subscription.pause": "paused",
        "subscription.cancel": "cancelled",
    }
    if event_type in status_by_event:
        if event.get("id") and event_type == "subscription.create":
            user.subscription_id = str(event["id"])
        user.subscription_status = status_by_event[event_type]
        db.commit()
        return f"suscripción {user.subscription_status}"

    db.commit()
    return "sin cambios"
