"""Tablas de la base de datos."""

from __future__ import annotations

import secrets
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.mysql import MEDIUMTEXT
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, utcnow


def _public_id() -> str:
    return secrets.token_urlsafe(9)


# --------------------------------------------------------------- Cuentas
class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime)
    # Suscripción Pro: el plan está activo mientras pro_until sea futuro (cada pago lo extiende).
    pro_until: Mapped[datetime | None] = mapped_column(DateTime)
    # Prueba gratis de Pro (3 días desde que se crea la cuenta).
    trial_until: Mapped[datetime | None] = mapped_column(DateTime)
    # El aviso "Tu prueba Pro termina en…" sale una sola vez, al principio; luego no vuelve a molestar.
    trial_notice_seen_at: Mapped[datetime | None] = mapped_column(DateTime)
    billing_customer_id: Mapped[str | None] = mapped_column(String(64), index=True)
    subscription_id: Mapped[str | None] = mapped_column(String(64), index=True)
    subscription_status: Mapped[str | None] = mapped_column(String(20))
    billing_provider: Mapped[str | None] = mapped_column(String(20))  # "paypal" o "recurrente"
    # Alertas por WhatsApp (ver app/services/whatsapp.py). Un número solo cuenta cuando se confirmó con
    # el código que llega por WhatsApp: así nadie puede recibir (ni causar) avisos en un número ajeno.
    whatsapp_number: Mapped[str | None] = mapped_column(String(16))  # solo dígitos, con código de país
    whatsapp_verified_at: Mapped[datetime | None] = mapped_column(DateTime)
    whatsapp_paused: Mapped[bool | None] = mapped_column(Boolean)
    whatsapp_pending: Mapped[str | None] = mapped_column(String(16))  # número esperando su código
    whatsapp_code_hash: Mapped[str | None] = mapped_column(String(64))
    whatsapp_code_expires_at: Mapped[datetime | None] = mapped_column(DateTime)
    whatsapp_code_attempts: Mapped[int | None] = mapped_column(Integer)
    # Conectar escaneando un QR: el código del mensaje que la persona le envía al WhatsApp de Keizo (vence con
    # whatsapp_code_expires_at). Solo conecta si ese mensaje llega desde whatsapp_pending.
    whatsapp_link_token: Mapped[str | None] = mapped_column(String(12))
    # Confirmado en modo prueba (sin WhatsApp Business): al activar el envío real se confirma otra vez.
    whatsapp_test_only: Mapped[bool | None] = mapped_column(Boolean)

    # Alertas por correo (ver app/services/email_alerts.py). Un correo solo cuenta cuando se confirmó con el
    # código que llega a ese buzón: así nadie puede recibir (ni causar) avisos en un correo ajeno.
    email_alert: Mapped[str | None] = mapped_column(String(254))  # correo confirmado que recibe los avisos
    email_alert_verified_at: Mapped[datetime | None] = mapped_column(DateTime)
    email_alert_paused: Mapped[bool | None] = mapped_column(Boolean)
    email_alert_pending: Mapped[str | None] = mapped_column(String(254))  # correo esperando su código
    email_alert_code_hash: Mapped[str | None] = mapped_column(String(64))
    email_alert_code_expires_at: Mapped[datetime | None] = mapped_column(DateTime)
    email_alert_code_attempts: Mapped[int | None] = mapped_column(Integer)


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)


# ----------------------------------------------------- Sitios protegidos
class Site(Base):
    __tablename__ = "sites"
    __table_args__ = (UniqueConstraint("user_id", "domain", name="uq_site_user_domain"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(16), unique=True, default=_public_id)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    domain: Mapped[str] = mapped_column(String(253))
    verification_token: Mapped[str] = mapped_column(String(64))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime)
    verification_method: Mapped[str | None] = mapped_column(String(10))
    api_key_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    api_key_prefix: Mapped[str | None] = mapped_column(String(16))
    agent_version: Mapped[str | None] = mapped_column(String(20))
    agent_mode: Mapped[str | None] = mapped_column(String(10))
    agent_last_seen_at: Mapped[datetime | None] = mapped_column(DateTime)
    requests_inspected: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    # Detectada sola al conectar la web (ver app/scanner/platform.py): "shopify", "wordpress"…
    platform: Mapped[str | None] = mapped_column(String(20))
    # Vigilancia 24/7 (ver app/services/monitor.py): el último resultado, para mostrarlo sin calcular.
    monitor_status: Mapped[str | None] = mapped_column(String(8))  # "up" o "down"
    monitor_checked_at: Mapped[datetime | None] = mapped_column(DateTime)
    monitor_response_ms: Mapped[int | None] = mapped_column(Integer)
    monitor_failures: Mapped[int | None] = mapped_column(Integer, default=0)  # fallas seguidas
    monitor_down_since: Mapped[datetime | None] = mapped_column(DateTime)
    tls_status: Mapped[str | None] = mapped_column(String(12))  # ok, chain, invalid, unavailable
    tls_expires_at: Mapped[datetime | None] = mapped_column(DateTime)
    # Hasta cuándo su dueño está mirando el Centro en vivo (mientras tanto se revisa más seguido).
    live_until: Mapped[datetime | None] = mapped_column(DateTime)


class SiteCheck(Base):
    """Una revisión de la vigilancia 24/7: la web respondió o no, y en cuánto tiempo."""

    __tablename__ = "site_checks"
    __table_args__ = (Index("ix_check_site_time", "site_id", "checked_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"))
    checked_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    ok: Mapped[bool] = mapped_column(Boolean)
    status: Mapped[int | None] = mapped_column(Integer)
    response_ms: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(String(160))


class AttackEvent(Base):
    """Un ataque detenido por el agente instalado en un sitio."""

    __tablename__ = "attack_events"
    __table_args__ = (
        UniqueConstraint("site_id", "event_uid", name="uq_attack_site_uid"),
        Index("ix_attack_site_time", "site_id", "occurred_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"))
    event_uid: Mapped[str] = mapped_column(String(32))
    occurred_at: Mapped[datetime] = mapped_column(DateTime)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    action: Mapped[str] = mapped_column(String(10))
    status: Mapped[int] = mapped_column(Integer)
    client_ip: Mapped[str] = mapped_column(String(45))
    method: Mapped[str] = mapped_column(String(16))
    path: Mapped[str] = mapped_column(String(512))
    score: Mapped[int] = mapped_column(Integer)
    categories: Mapped[str] = mapped_column(String(200))
    rules: Mapped[str] = mapped_column(String(400))
    snippet: Mapped[str] = mapped_column(String(300))
    user_agent: Mapped[str] = mapped_column(String(300))


class WhatsAppMessage(Base):
    """Un mensaje de WhatsApp de Keizo: código para conectar el número, ataque en curso o amenaza neutralizada."""

    __tablename__ = "whatsapp_messages"
    __table_args__ = (Index("ix_wa_site_time", "site_id", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    site_id: Mapped[int | None] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(10))  # "code", "attack" o "clear"
    to_number: Mapped[str] = mapped_column(String(16))
    client_ip: Mapped[str | None] = mapped_column(String(45))  # el atacante del combate avisado
    text: Mapped[str] = mapped_column(String(800))  # lo que dice el mensaje (los códigos nunca se guardan)
    status: Mapped[str] = mapped_column(String(10))  # "sent", "test" (modo prueba) o "failed"
    error: Mapped[str | None] = mapped_column(String(200))
    provider_id: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime)  # combate avisado que ya terminó


# ----------------------------------------------- Análisis de seguridad
class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # "quick" o "deep"
    score: Mapped[int] = mapped_column(Integer)
    grade: Mapped[str] = mapped_column(String(2))
    # En MySQL, TEXT llega solo a 64 KB; MEDIUMTEXT admite reportes grandes.
    result_json: Mapped[str] = mapped_column(Text().with_variant(MEDIUMTEXT(), "mysql"))
    visitor_id: Mapped[str | None] = mapped_column(String(64), index=True)
    internal: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class Claim(Base):
    """Verificación anónima de un dominio (para el análisis profundo sin cuenta)."""

    __tablename__ = "claims"

    id: Mapped[int] = mapped_column(primary_key=True)
    visitor_id: Mapped[str] = mapped_column(String(64), index=True)
    domain: Mapped[str] = mapped_column(String(253), index=True)
    token: Mapped[str] = mapped_column(String(64))
    method: Mapped[str | None] = mapped_column(String(10))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime)


# ------------------------------------------------- Métricas de uso real
class PageView(Base):
    """Una página vista por una persona real (confirmada por el navegador, no por robots)."""

    __tablename__ = "page_views"

    id: Mapped[int] = mapped_column(primary_key=True)
    path: Mapped[str] = mapped_column(String(200))
    visitor_id: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class Event(Base):
    """Una acción importante: analizar, crear cuenta, conectar el agente..."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(40), index=True)
    visitor_id: Mapped[str] = mapped_column(String(64), index=True)
    domain: Mapped[str | None] = mapped_column(String(253))
    internal: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


# ------------------------------------------------------------------ Pagos
class CheckoutSession(Base):
    """Un intento de pago iniciado por un usuario (checkout de Recurrente o suscripción de PayPal)."""

    __tablename__ = "checkouts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # Recurrente (ch_...) o PayPal (I-...)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="unpaid")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Payment(Base):
    """Un cobro exitoso. intent_id es único: un mismo pago nunca se cuenta dos veces."""

    __tablename__ = "payments"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(20), default="recurrente")
    intent_id: Mapped[str] = mapped_column(String(64), unique=True)
    checkout_id: Mapped[str | None] = mapped_column(String(64))
    amount_in_cents: Mapped[int] = mapped_column(Integer)
    currency: Mapped[str] = mapped_column(String(3))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    refunded_at: Mapped[datetime | None] = mapped_column(DateTime)  # reembolsado o revertido: ya no da Pro


class WebhookEvent(Base):
    """Avisos ya procesados (evita procesar dos veces el mismo reintento)."""

    __tablename__ = "webhook_events"

    id: Mapped[str] = mapped_column(String(100), primary_key=True)  # svix-id (Recurrente) o id del evento (PayPal)
    event_type: Mapped[str] = mapped_column(String(60))
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


# --------------------------------------------------------- Ajustes del sistema
class AppSetting(Base):
    """Ajustes que el dueño configura dentro de Keizo (p. ej. el correo SMTP), guardados en la base para
    sobrevivir a los reinicios de Render sin ponerlos en variables de entorno ni en el código (repo público)."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)
