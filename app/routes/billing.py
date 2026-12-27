"""Precios, pago del plan Pro, gestión de la suscripción y avisos (webhooks) de PayPal y Recurrente."""

from __future__ import annotations

import json
import logging

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from ..config import settings
from ..db import SessionLocal
from ..deps import CurrentUser, DbSession, RequiredUser
from ..models import Payment
from ..services import analytics, billing, paypal
from ..services.plans import FREE, PRO, has_paid_pro, plan_for, plan_state, price_label
from ..web import client_ip, is_internal, limiter, render, visitor_id

logger = logging.getLogger("kaizo.billing")
router = APIRouter()


@router.get("/precios", response_class=HTMLResponse)
def pricing(request: Request, user: CurrentUser) -> HTMLResponse:
    return render(
        request,
        "precios.html",
        user=user,
        free=FREE,
        pro=PRO,
        pro_price=price_label(PRO.price_cents),
        user_is_pro=has_paid_pro(user),
        state=plan_state(user) if user else None,
        payments_enabled=settings.payments_enabled,
    )


@router.post("/pago/checkout", response_model=None)
def checkout(request: Request, db: DbSession, user: RequiredUser) -> Response:
    return _start_checkout(request, db, user)


@router.get("/pago/iniciar", response_model=None)
def checkout_start(request: Request, db: DbSession, user: RequiredUser) -> Response:
    """Inicia el pago con un GET: para enviar aquí al usuario justo después de registrarse."""
    return _start_checkout(request, db, user)


def _start_checkout(request: Request, db: DbSession, user: RequiredUser) -> Response:
    if has_paid_pro(user) and user.subscription_status == "active":
        return RedirectResponse("/cuenta/plan", status_code=303)
    if not limiter.allow(f"checkout:{user.id}", limit=5, window_seconds=600):
        return _message(
            request, user, "Espera un momento", "Iniciaste varios pagos seguidos. Intenta de nuevo en unos minutos.", 429
        )
    try:
        start = paypal.start_subscription if _provider() == "paypal" else billing.start_checkout
        url = start(db, user)
    except billing.BillingError as exc:
        return _message(request, user, "No pudimos iniciar el pago", str(exc), 503)
    analytics.track(db, "checkout_started", visitor_id(request), internal=is_internal(request))
    return RedirectResponse(url, status_code=303)


@router.get("/pago/exito", response_class=HTMLResponse)
def checkout_success(request: Request, db: DbSession, user: RequiredUser) -> HTMLResponse:
    try:
        if _provider() == "paypal":
            confirmed = paypal.confirm_return(db, user, request.query_params.get("subscription_id"))
        else:
            confirmed = billing.confirm_latest_checkout(db, user)
    except billing.BillingError:
        confirmed = False
    if confirmed or has_paid_pro(user):
        analytics.track(db, "upgraded", visitor_id(request), internal=is_internal(request))
        return _message(
            request,
            user,
            "¡Bienvenido a Pro!",
            "Tu pago fue confirmado. Ya tienes hasta 10 sitios, 90 días de historial y exportación de ataques.",
            200,
            link="/panel",
            link_text="Ir a mis sitios",
            icon_name="seal",
            color="green",
        )
    return _message(
        request,
        user,
        "Estamos confirmando tu pago",
        "La pasarela todavía no nos confirma el cobro. Suele tardar unos segundos; recarga esta página en un momento.",
        200,
        link="/pago/exito",
        link_text="Volver a comprobar",
        icon_name="clock",
        color="sky",
    )


@router.get("/cuenta/plan", response_class=HTMLResponse)
def my_plan(request: Request, db: DbSession, user: RequiredUser) -> HTMLResponse:
    payments = db.scalars(select(Payment).where(Payment.user_id == user.id).order_by(Payment.created_at.desc()).limit(24)).all()
    return render(
        request,
        "plan.html",
        user=user,
        plan=plan_for(user),
        state=plan_state(user),
        pro=PRO,
        pro_price=price_label(PRO.price_cents),
        payments=payments,
        payments_enabled=settings.payments_enabled,
    )


@router.post("/cuenta/plan/cancelar", response_model=None)
def cancel(request: Request, db: DbSession, user: RequiredUser) -> Response:
    try:
        if user.billing_provider == "paypal":
            paypal.cancel(db, user)
        else:
            billing.cancel_subscription(db, user)
    except billing.BillingError as exc:
        return _message(request, user, "No pudimos cancelar", str(exc), 503, link="/cuenta/plan", link_text="Volver")
    return RedirectResponse("/cuenta/plan", status_code=303)


def _provider() -> str | None:
    return settings.payment_provider


# ------------------------------------------------------------- Webhook
def _process(event: dict, message_id: str) -> str:
    with SessionLocal() as db:
        if billing.already_processed(db, message_id, str(event.get("event_type", ""))):
            return "duplicado"
        return billing.handle_event(db, event)


@router.post("/api/v1/pagos/recurrente")
async def recurrente_webhook(request: Request) -> Response:
    secret = settings.recurrente_webhook_secret
    if not secret:
        return JSONResponse({"detail": "Webhook no configurado"}, status_code=503)
    if not limiter.allow(f"webhook:{client_ip(request)}", limit=600, window_seconds=60):
        return JSONResponse({"detail": "Demasiadas solicitudes"}, status_code=429)
    body = await request.body()
    headers = {key.lower(): value for key, value in request.headers.items()}
    try:
        billing.verify_signature(secret, headers, body)
        event = json.loads(body)
    except (billing.BillingError, ValueError) as exc:
        logger.warning("Aviso de pago rechazado: %s", exc)
        return JSONResponse({"detail": "Firma inválida"}, status_code=400)
    if not isinstance(event, dict):
        return JSONResponse({"detail": "Formato inválido"}, status_code=400)
    result = await run_in_threadpool(_process, event, headers["svix-id"])
    return JSONResponse({"ok": True, "result": result})


def _process_paypal(event: dict) -> str:
    with SessionLocal() as db:
        if billing.already_processed(db, f"paypal:{event.get('id')}", str(event.get("event_type", ""))):
            return "duplicado"
        try:
            return paypal.handle_event(db, event)
        except billing.BillingError:
            # Se borra la marca para que el reintento de PayPal vuelva a intentarlo.
            db.rollback()
            billing.forget_event(db, f"paypal:{event.get('id')}")
            raise


@router.post("/api/v1/pagos/paypal")
async def paypal_webhook(request: Request) -> Response:
    client = paypal.get_client()
    webhook_id = settings.paypal_webhook_id
    if client is None or not webhook_id:
        return JSONResponse({"detail": "Webhook no configurado"}, status_code=503)
    if not limiter.allow(f"webhook:{client_ip(request)}", limit=600, window_seconds=60):
        return JSONResponse({"detail": "Demasiadas solicitudes"}, status_code=429)
    body = await request.body()
    headers = {key.lower(): value for key, value in request.headers.items()}
    try:
        event = json.loads(body)
        authentic = (
            isinstance(event, dict)
            and event.get("id")
            and await run_in_threadpool(client.verify_webhook, headers, body, webhook_id)
        )
    except (billing.BillingError, ValueError, UnicodeDecodeError) as exc:
        logger.warning("Aviso de PayPal rechazado: %s", exc)
        authentic = False
    if not authentic:
        return JSONResponse({"detail": "Firma inválida"}, status_code=400)
    try:
        result = await run_in_threadpool(_process_paypal, event)
    except billing.BillingError:
        return JSONResponse({"detail": "PayPal no respondió; reintenta"}, status_code=503)
    return JSONResponse({"ok": True, "result": result})


def _message(
    request: Request,
    user: object,
    title: str,
    message: str,
    status_code: int,
    *,
    link: str = "/precios",
    link_text: str = "Ver planes",
    icon_name: str = "card",
    color: str = "blue",
) -> HTMLResponse:
    return render(
        request,
        "message.html",
        status_code,
        user=user,
        title=title,
        message=message,
        link=link,
        link_text=link_text,
        icon_name=icon_name,
        color=color,
    )
