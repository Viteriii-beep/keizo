"""Alertas por correo: el cliente conecta el correo que quiera y Keizo le envía ahí los informes y avisos.

Para conectar, el cliente escribe su correo y Keizo le manda un código de 6 dígitos a ese buzón; al escribirlo
queda confirmado (así nadie puede poner un correo ajeno). Después recibe los avisos de ataques y caídas por
correo. Se envía con services/mailer.py (SMTP, p. ej. Gmail). Sin SMTP configurado, queda en modo prueba.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from ..config import settings
from ..db import utcnow
from ..models import User
from . import email_templates, mailer
from .accounts import normalize_email

_ACCENT = {"alert": email_templates.RED, "good": email_templates.GREEN, "info": email_templates.SKY}

logger = logging.getLogger("kaizo.email_alerts")

CODE_TTL = timedelta(minutes=15)
CODE_ATTEMPTS = 5
RESEND_AFTER = timedelta(seconds=45)

APP_NAME = "Keizo"


class EmailAlertError(Exception):
    """Un problema que se le muestra al usuario al conectar el correo."""

    def __init__(self, message: str, field: str = "") -> None:
        super().__init__(message)
        self.field = field


def connected(user: User | None) -> bool:
    """True si el cliente tiene un correo confirmado que recibe los avisos."""
    return bool(user and user.email_alert and user.email_alert_verified_at)


def active(user: User | None) -> bool:
    """Conectado y sin pausar: los avisos salen por correo."""
    return connected(user) and not (user and user.email_alert_paused)


def card_state(user: User, now: datetime | None = None) -> str:
    """on / paused (conectado) · code (esperando el código) · off."""
    now = now or utcnow()
    if connected(user):
        return "paused" if user.email_alert_paused else "on"
    expires = user.email_alert_code_expires_at
    if user.email_alert_pending and expires is not None and expires > now:
        return "code"
    return "off"


def _code() -> str:
    return f"{secrets.randbelow(10**6):06d}"


def _code_hash(user_id: int, email: str, code: str) -> str:
    return hashlib.sha256(f"kaizo-mail|{user_id}|{email}|{code}".encode()).hexdigest()


CODE_SUBJECT = "Tu código para conectar el correo a Keizo"
CODE_BODY = (
    "Hola,\n\n"
    "Tu código para conectar este correo a {app} es:\n\n"
    "    {code}\n\n"
    "Escríbelo en la página para empezar a recibir los avisos de seguridad de tu web.\n"
    "Vence en {minutes} minutos. Si no lo pediste, ignora este mensaje.\n\n"
    "— {app}"
)
WELCOME_SUBJECT = "Correo conectado a Keizo ✓"
WELCOME_BODY = (
    "¡Listo! Este correo quedó conectado a {app}.\n\n"
    "Aquí te avisaremos al instante si atacan tu web o si se cae, y cuando todo vuelve a la normalidad.\n"
    "Puedes pausar o quitar los avisos cuando quieras desde tu panel.\n\n"
    "— {app}"
)


def start(db: Session, user: User, email: str, now: datetime | None = None) -> str:
    """Envía un código al correo que el cliente quiere conectar. Devuelve el correo normalizado."""
    now = now or utcnow()
    try:
        to = normalize_email(email)
    except Exception:
        raise EmailAlertError("Escribe un correo válido, por ejemplo: ana@minegocio.com", "email") from None
    if not mailer.available():
        raise EmailAlertError("no_disponible")
    expires = user.email_alert_code_expires_at
    if user.email_alert_pending == to and expires is not None and expires - CODE_TTL > now - RESEND_AFTER:
        raise EmailAlertError("Espera unos segundos antes de pedir otro código.")
    code = _code()
    minutes = int(CODE_TTL.total_seconds() // 60)
    body = CODE_BODY.format(app=APP_NAME, code=code, minutes=minutes)
    inner = (
        email_templates.paragraphs("Usa este código para conectar tu correo a Keizo y empezar a recibir los avisos de seguridad de tu web:")
        + email_templates.code_box(code)
        + email_templates.paragraphs(f"Vence en {minutes} minutos. Si no lo pediste, ignora este mensaje.")
    )
    html_body = email_templates.shell("Tu código de conexión", "Tu código para conectar el correo a Keizo", inner)
    sent, error = mailer.send(to, CODE_SUBJECT, body, html=html_body)
    if not sent:
        logger.warning("Correo: no se pudo enviar el código a %s (%s)", to, error)
        raise EmailAlertError("No pudimos enviar el código a ese correo. Revísalo e inténtalo de nuevo.", "email")
    user.email_alert_pending = to
    user.email_alert_code_hash = _code_hash(user.id, to, code)
    user.email_alert_code_expires_at = now + CODE_TTL
    user.email_alert_code_attempts = 0
    db.commit()
    return to


def confirm(db: Session, user: User, code: str, now: datetime | None = None) -> None:
    now = now or utcnow()
    if not user.email_alert_pending or not user.email_alert_code_hash or not user.email_alert_code_expires_at:
        raise EmailAlertError("Primero pide el código a tu correo.")
    if user.email_alert_code_expires_at < now:
        raise EmailAlertError("Ese código venció. Pide uno nuevo.")
    if (user.email_alert_code_attempts or 0) >= CODE_ATTEMPTS:
        raise EmailAlertError("Demasiados intentos. Pide un código nuevo.")
    user.email_alert_code_attempts = (user.email_alert_code_attempts or 0) + 1
    clean = re.sub(r"\D", "", code or "")
    if not hmac.compare_digest(_code_hash(user.id, user.email_alert_pending, clean), user.email_alert_code_hash):
        db.commit()
        raise EmailAlertError("Ese código no es correcto. Revisa el mensaje de tu correo.")
    user.email_alert = user.email_alert_pending
    user.email_alert_verified_at = now
    user.email_alert_paused = False
    user.email_alert_pending = None
    user.email_alert_code_hash = None
    user.email_alert_code_expires_at = None
    user.email_alert_code_attempts = 0
    db.commit()
    welcome = WELCOME_BODY.format(app=APP_NAME)
    inner = email_templates.paragraphs(welcome)
    html_body = email_templates.shell("Correo conectado", "Tu correo quedó conectado a Keizo", inner, email_templates.GREEN)
    mailer.send(user.email_alert, WELCOME_SUBJECT, welcome, html=html_body)


def cancel(db: Session, user: User) -> None:
    """Deja de esperar el código (vuelve a pedir el correo)."""
    user.email_alert_pending = None
    user.email_alert_code_hash = None
    user.email_alert_code_expires_at = None
    user.email_alert_code_attempts = 0
    db.commit()


def disconnect(db: Session, user: User) -> None:
    user.email_alert = None
    user.email_alert_verified_at = None
    user.email_alert_paused = None
    cancel(db, user)


def set_paused(db: Session, user: User, paused: bool) -> None:
    if connected(user):
        user.email_alert_paused = paused
        db.commit()


def send_alert(user: User, subject: str, text: str, level: str = "info", cta_url: str | None = None, cta_text: str = "Ver en vivo") -> bool:
    """Envía un aviso con la marca Keizo al correo conectado (si está activo). Devuelve si salió.

    level: "alert" (rojo), "good" (verde) o "info" (sky). cta_url: enlace para el botón (p. ej. el Centro en vivo)."""
    if not active(user) or not user.email_alert:
        return False
    accent = _ACCENT.get(level, email_templates.SKY)
    body_text = text
    if cta_url:  # si hay botón, quitamos la línea "Mírala en vivo: …" para no repetir el enlace
        kept = [ln for ln in text.splitlines() if not ln.strip().lower().startswith("mírala en vivo")]
        body_text = "\n".join(kept).strip()
    inner = email_templates.paragraphs(body_text)
    if cta_url:
        inner += email_templates.button(cta_text, cta_url, accent)
    html_body = email_templates.shell(subject, subject, inner, accent)
    sent, _ = mailer.send(user.email_alert, subject, text, html=html_body)
    return sent


def mask(email: str | None) -> str:
    """Oculta el correo para mostrarlo: a****@dominio.com."""
    if not email or "@" not in email:
        return email or ""
    name, domain = email.split("@", 1)
    shown = name[0] + "****" if name else "****"
    return f"{shown}@{domain}"


NOTICES = {
    "enviado": ("info", "Te enviamos un código a tu correo. Revísalo (mira también Spam) y escríbelo aquí."),
    "conectado": ("ok", "¡Correo conectado! Aquí recibirás los avisos de tu web."),
    "pausado": ("info", "Avisos por correo en pausa."),
    "reanudado": ("ok", "Avisos por correo reanudados."),
    "quitado": ("info", "Quitamos tu correo. Puedes conectarlo de nuevo cuando quieras."),
}
ERRORS = {
    "no_disponible": "El correo aún no está disponible. Inténtalo más tarde.",
    "muchos": "Demasiados intentos. Espera unos minutos.",
}


def card_data(user: User, notice: str = "", error: str = "", now: datetime | None = None) -> dict[str, object]:
    """Lo que necesita la tarjeta de correo en el panel del sitio."""
    now = now or utcnow()
    state = card_state(user, now)
    tone, text = NOTICES.get(notice, ("", ""))
    if error:
        tone, text = "error", ERRORS.get(error, error)
    resend_in = 0
    expires = user.email_alert_code_expires_at
    if state == "code" and expires is not None:
        resend_in = max(0, int(((expires - CODE_TTL + RESEND_AFTER) - now).total_seconds()) + 1)
    return {
        "state": state,
        "enabled": mailer.available(),
        "email": mask(user.email_alert),
        "pending": mask(user.email_alert_pending),
        "resend_in": resend_in,
        "code_minutes": int(CODE_TTL.total_seconds() // 60),
        "notice": text,
        "tone": tone,
    }
