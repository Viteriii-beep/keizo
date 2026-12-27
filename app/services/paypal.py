"""Cobros con PayPal (suscripción mensual al plan Pro).

Regla de oro: el plan Pro se activa SOLO cuando PayPal confirma un cobro completado, y esa
confirmación siempre se consulta directo a la API de PayPal. Ni la redirección del navegador
ni el contenido de un aviso (webhook) bastan por sí solos.

Flujo:
1. El usuario toca "Activar Pro" → creamos una suscripción en PayPal y lo enviamos a aprobarla.
2. Al volver, consultamos a PayPal la suscripción y sus cobros; cada cobro completado de
   5 USD (o más) extiende Pro un mes. Cada cobro se cuenta una sola vez (por su id de transacción).
3. Renovaciones, cancelaciones y reembolsos llegan por webhook (verificado con PayPal) y, además,
   una revisión periódica consulta las suscripciones por vencer: funciona aun sin URL pública.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import utcnow
from ..models import CheckoutSession, Payment, User
from .billing import PRO_PERIOD, BillingError, record_payment

logger = logging.getLogger("kaizo.paypal")

API_BASES = {"live": "https://api-m.paypal.com", "sandbox": "https://api-m.sandbox.paypal.com"}
PROVIDER = "paypal"
# Estados de PayPal → estados de Keizo.
STATUS_MAP = {
    "APPROVAL_PENDING": "pending",
    "APPROVED": "pending",
    "ACTIVE": "active",
    "SUSPENDED": "past_due",
    "CANCELLED": "cancelled",
    "EXPIRED": "cancelled",
}
REVOKED_STATES = {"REFUNDED", "REVERSED"}
WEBHOOK_EVENTS = (
    "BILLING.SUBSCRIPTION.ACTIVATED",
    "BILLING.SUBSCRIPTION.CANCELLED",
    "BILLING.SUBSCRIPTION.EXPIRED",
    "BILLING.SUBSCRIPTION.SUSPENDED",
    "BILLING.SUBSCRIPTION.RE-ACTIVATED",
    "BILLING.SUBSCRIPTION.PAYMENT.FAILED",
    "PAYMENT.SALE.COMPLETED",
    "PAYMENT.SALE.REFUNDED",
    "PAYMENT.SALE.REVERSED",
)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _cents(amount: Mapping[str, Any] | None) -> tuple[int, str]:
    if not isinstance(amount, Mapping):
        return 0, ""
    try:
        cents = int((Decimal(str(amount.get("value", "0"))) * 100).to_integral_value())
    except InvalidOperation:
        cents = 0
    return cents, str(amount.get("currency_code", ""))


class PayPalClient:
    def __init__(
        self, client_id: str, client_secret: str, mode: str = "sandbox", transport: httpx.BaseTransport | None = None
    ) -> None:
        self._auth = (client_id, client_secret)
        self._http = httpx.Client(base_url=API_BASES.get(mode, API_BASES["sandbox"]), timeout=20.0, transport=transport)
        self._token: str | None = None
        self._token_expires = 0.0
        self._lock = threading.Lock()

    # ------------------------------------------------------------ Acceso
    def _access_token(self) -> str:
        with self._lock:
            if self._token and time.monotonic() < self._token_expires:
                return self._token
            try:
                response = self._http.post("/v1/oauth2/token", data={"grant_type": "client_credentials"}, auth=self._auth)
            except httpx.HTTPError as exc:
                raise BillingError("No pudimos comunicarnos con PayPal. Intenta de nuevo.") from exc
            if response.status_code != 200:
                logger.error("PayPal rechazó las credenciales (%s): %s", response.status_code, response.text[:200])
                raise BillingError("Las credenciales de PayPal no son válidas.")
            data = response.json()
            self._token = str(data["access_token"])
            self._token_expires = time.monotonic() + max(60, int(data.get("expires_in", 300)) - 120)
            return self._token

    def warm_up(self) -> None:
        """Deja listo el acceso y la conexión con PayPal, para que "Suscribirme a Pro" sea inmediato."""
        self._access_token()

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self._access_token()}", "Accept": "application/json"}
        headers.update(kwargs.pop("headers", {}))
        try:
            response = self._http.request(method, path, headers=headers, **kwargs)
        except httpx.HTTPError as exc:
            raise BillingError("No pudimos comunicarnos con PayPal. Intenta de nuevo.") from exc
        if response.status_code >= 400:
            logger.error("PayPal respondió %s en %s %s: %s", response.status_code, method, path, response.text[:300])
            raise BillingError("PayPal rechazó la solicitud. Intenta de nuevo en unos minutos.")
        if not response.content:
            return {}
        data = response.json()
        return data if isinstance(data, dict) else {}

    # ------------------------------------------------- Producto y plan
    def create_product(self, name: str) -> dict[str, Any]:
        body = {"name": name, "description": f"{name}: protección en tiempo real", "type": "SERVICE", "category": "SOFTWARE"}
        return self._request("POST", "/v1/catalogs/products", json=body)

    def create_plan(self, product_id: str, name: str, price_cents: int) -> dict[str, Any]:
        body = {
            "product_id": product_id,
            "name": name,
            "status": "ACTIVE",
            "billing_cycles": [
                {
                    "frequency": {"interval_unit": "MONTH", "interval_count": 1},
                    "tenure_type": "REGULAR",
                    "sequence": 1,
                    "total_cycles": 0,
                    "pricing_scheme": {"fixed_price": {"value": f"{price_cents / 100:.2f}", "currency_code": "USD"}},
                }
            ],
            "payment_preferences": {"auto_bill_outstanding": True, "payment_failure_threshold": 2},
        }
        return self._request("POST", "/v1/billing/plans", json=body)

    def create_webhook(self, url: str) -> dict[str, Any]:
        body = {"url": url, "event_types": [{"name": name} for name in WEBHOOK_EVENTS]}
        return self._request("POST", "/v1/notifications/webhooks", json=body)

    # ----------------------------------------------------- Suscripciones
    def create_subscription(self, *, plan_id: str, user_id: int, return_url: str, cancel_url: str) -> dict[str, Any]:
        body = {
            "plan_id": plan_id,
            "custom_id": str(user_id),
            "application_context": {
                "brand_name": settings.app_name,
                "shipping_preference": "NO_SHIPPING",
                "user_action": "SUBSCRIBE_NOW",
                "return_url": return_url,
                "cancel_url": cancel_url,
            },
        }
        return self._request("POST", "/v1/billing/subscriptions", json=body, headers={"Prefer": "return=representation"})

    def get_subscription(self, subscription_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/billing/subscriptions/{subscription_id}")

    def list_transactions(self, subscription_id: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        data = self._request(
            "GET",
            f"/v1/billing/subscriptions/{subscription_id}/transactions",
            params={"start_time": _iso(start), "end_time": _iso(end)},
        )
        transactions = data.get("transactions") or []
        return [t for t in transactions if isinstance(t, dict)]

    def cancel_subscription(self, subscription_id: str, reason: str) -> None:
        self._request("POST", f"/v1/billing/subscriptions/{subscription_id}/cancel", json={"reason": reason})

    # ----------------------------------------------------------- Avisos
    def verify_webhook(self, headers: Mapping[str, str], raw_body: bytes, webhook_id: str) -> bool:
        """Pregunta a PayPal si el aviso es auténtico. Se envía el cuerpo tal cual llegó (sin re-serializar)."""
        fields = {
            "auth_algo": headers.get("paypal-auth-algo", ""),
            "cert_url": headers.get("paypal-cert-url", ""),
            "transmission_id": headers.get("paypal-transmission-id", ""),
            "transmission_sig": headers.get("paypal-transmission-sig", ""),
            "transmission_time": headers.get("paypal-transmission-time", ""),
            "webhook_id": webhook_id,
        }
        if not all(fields.values()):
            return False
        body = json.dumps(fields)[:-1] + ', "webhook_event": ' + raw_body.decode("utf-8") + "}"
        result = self._request(
            "POST",
            "/v1/notifications/verify-webhook-signature",
            content=body.encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        return result.get("verification_status") == "SUCCESS"


_client: PayPalClient | None = None
_client_lock = threading.Lock()


def is_configured() -> bool:
    return bool(settings.paypal_client_id and settings.paypal_client_secret and settings.paypal_plan_id)


def get_client() -> PayPalClient | None:
    """Cliente de PayPal (reutiliza el token de acceso), o None si PayPal no está configurado."""
    global _client
    if not is_configured():
        return None
    with _client_lock:
        if _client is None:
            _client = PayPalClient(str(settings.paypal_client_id), str(settings.paypal_client_secret), settings.paypal_mode)
        return _client


def _require_client() -> PayPalClient:
    client = get_client()
    if client is None:
        raise BillingError("Los pagos todavía no están activados. Vuelve a intentarlo pronto.")
    return client


# ------------------------------------------------------------- Checkout
def start_subscription(db: Session, user: User) -> str:
    """Crea la suscripción en PayPal y devuelve el enlace para que el cliente la apruebe."""
    client = _require_client()
    data = client.create_subscription(
        plan_id=str(settings.paypal_plan_id),
        user_id=user.id,
        return_url=f"{settings.public_url}/pago/exito",
        cancel_url=f"{settings.public_url}/precios",
    )
    subscription_id = data.get("id")
    approve = next((link.get("href") for link in data.get("links") or [] if link.get("rel") == "approve"), None)
    if not subscription_id or not approve:
        raise BillingError("PayPal no devolvió el enlace de pago.")
    db.add(CheckoutSession(id=str(subscription_id), user_id=user.id, status="pending"))
    db.commit()
    return str(approve)


def _owner_id(db: Session, subscription_id: str, data: Mapping[str, Any]) -> int | None:
    """Usuario dueño de la suscripción: debe coincidir lo que guardamos y lo que dice PayPal."""
    session = db.get(CheckoutSession, subscription_id)
    custom = str(data.get("custom_id", ""))
    if session is not None:
        return session.user_id if (not custom or custom == str(session.user_id)) else None
    user = db.scalar(select(User).where(User.subscription_id == subscription_id))
    if user is not None:
        return user.id if (not custom or custom == str(user.id)) else None
    return None


def sync_subscription(db: Session, subscription_id: str, client: PayPalClient | None = None) -> User | None:
    """Trae de PayPal el estado y los cobros de una suscripción y los aplica. Devuelve el usuario."""
    client = client or _require_client()
    data = client.get_subscription(subscription_id)
    owner = _owner_id(db, subscription_id, data)
    user = db.get(User, owner) if owner is not None else None
    if user is None:
        logger.warning("Suscripción %s sin usuario de Keizo asociado", subscription_id)
        return None

    now = utcnow()
    for tx in client.list_transactions(subscription_id, _since(data, now), now):
        _apply_transaction(db, user, subscription_id, tx)

    # El estado que dice PayPal manda (registrar un cobro viejo no reactiva una suscripción cancelada).
    status = STATUS_MAP.get(str(data.get("status", "")).upper())
    session = db.get(CheckoutSession, subscription_id)
    if session is not None and status:
        session.status = status
    if status in {"active", "past_due", "cancelled"}:
        user.subscription_id = subscription_id
        user.billing_provider = PROVIDER
        user.subscription_status = status
    db.commit()
    return user


def _since(data: Mapping[str, Any], now: datetime) -> datetime:
    """Desde cuándo pedir cobros: desde que se creó la suscripción (como mucho, 400 días atrás)."""
    oldest = now - timedelta(days=400)
    try:
        created = datetime.fromisoformat(str(data.get("create_time", "")).replace("Z", "+00:00"))
    except ValueError:
        return oldest
    created = created.astimezone(UTC).replace(tzinfo=None) if created.tzinfo else created
    return max(created - timedelta(days=1), oldest)


def payment_label() -> str:
    """Los cobros del modo de pruebas (sandbox) se guardan aparte: no son dinero real."""
    return PROVIDER if settings.paypal_mode == "live" else f"{PROVIDER}_sandbox"


def _apply_transaction(db: Session, user: User, subscription_id: str, tx: Mapping[str, Any]) -> None:
    tx_id, state = str(tx.get("id", "")), str(tx.get("status", "")).upper()
    if not tx_id:
        return
    if state == "COMPLETED":
        breakdown = tx.get("amount_with_breakdown") or {}
        cents, currency = _cents(breakdown.get("gross_amount") if isinstance(breakdown, Mapping) else None)
        recorded = record_payment(
            db,
            user,
            intent_id=tx_id,
            checkout_id=subscription_id,
            amount_in_cents=cents,
            currency=currency,
            provider=payment_label(),
        )
        if recorded:
            logger.info("Pago de PayPal %s registrado para el usuario %s", tx_id, user.id)
    elif state in REVOKED_STATES:
        revoke_payment(db, tx_id)


def revoke_payment(db: Session, transaction_id: str) -> bool:
    """Un cobro reembolsado o revertido quita el mes que había dado (una sola vez)."""
    payment = db.scalar(select(Payment).where(Payment.intent_id == transaction_id))
    if payment is None or payment.refunded_at is not None:
        return False
    payment.refunded_at = utcnow()
    user = db.get(User, payment.user_id)
    if user is not None and user.pro_until is not None:
        user.pro_until = max(user.pro_until - PRO_PERIOD, utcnow())
    db.commit()
    logger.warning("Pago %s reembolsado o revertido: se retiró el mes de Pro", transaction_id)
    return True


def confirm_return(db: Session, user: User, subscription_id: str | None) -> bool:
    """Al volver de PayPal: confirma consultando a PayPal (la redirección sola no prueba nada)."""
    if get_client() is None:
        return False
    if not subscription_id:
        latest = db.scalars(
            select(CheckoutSession)
            .where(CheckoutSession.user_id == user.id, CheckoutSession.id.like("I-%"))
            .order_by(CheckoutSession.created_at.desc())
            .limit(1)
        ).first()
        subscription_id = latest.id if latest else None
    if not subscription_id:
        return False
    session = db.get(CheckoutSession, subscription_id)
    if session is None or session.user_id != user.id:
        return False  # nadie puede reclamar la suscripción de otro
    before = user.pro_until
    synced = sync_subscription(db, subscription_id)
    db.refresh(user)
    return synced is not None and user.pro_until is not None and user.pro_until != before


def cancel(db: Session, user: User) -> None:
    """Detiene los cobros futuros en PayPal. Pro sigue activo hasta el final de lo ya pagado."""
    if user.subscription_id:
        _require_client().cancel_subscription(user.subscription_id, "Cancelado por el cliente desde Keizo")
    user.subscription_status = "cancelled"
    db.commit()


# ------------------------------------------------------------- Webhooks
def subscription_id_from_event(event: Mapping[str, Any]) -> str | None:
    resource = event.get("resource") or {}
    if not isinstance(resource, Mapping):
        return None
    event_type = str(event.get("event_type", ""))
    key = "id" if event_type.startswith("BILLING.SUBSCRIPTION.") else "billing_agreement_id"
    value = resource.get(key)
    return str(value) if value else None


def handle_event(db: Session, event: Mapping[str, Any]) -> str:
    """Aplica un aviso YA verificado. Nunca confía en su contenido: vuelve a consultar a PayPal."""
    event_type = str(event.get("event_type", ""))
    resource = event.get("resource") or {}
    if event_type in {"PAYMENT.SALE.REFUNDED", "PAYMENT.SALE.REVERSED"} and isinstance(resource, Mapping):
        sale_id = resource.get("sale_id") or resource.get("id")
        if sale_id and revoke_payment(db, str(sale_id)):
            return "pago revertido"
    subscription_id = subscription_id_from_event(event)
    if not subscription_id:
        return "sin suscripción"
    user = sync_subscription(db, subscription_id)
    return "sincronizado" if user is not None else "ignorado: usuario desconocido"


# ------------------------------------------------- Revisión periódica
def due_subscriptions(db: Session, now: datetime | None = None) -> Iterator[str]:
    """Suscripciones de PayPal que vencen pronto o están pendientes: hay que preguntar si ya cobraron."""
    now = now or utcnow()
    users = db.scalars(
        select(User).where(
            User.billing_provider == PROVIDER,
            User.subscription_id.is_not(None),
            User.subscription_status.in_(("active", "past_due")),
            or_(User.pro_until.is_(None), User.pro_until < now + timedelta(days=2)),
        )
    ).all()
    for user in users:
        if user.subscription_id:
            yield user.subscription_id


def sync_due(db: Session) -> int:
    client = get_client()
    if client is None:
        return 0
    count = 0
    for subscription_id in list(due_subscriptions(db)):
        try:
            sync_subscription(db, subscription_id, client)
            count += 1
        except BillingError as exc:
            db.rollback()
            logger.warning("No se pudo revisar la suscripción %s: %s", subscription_id, exc)
    return count
