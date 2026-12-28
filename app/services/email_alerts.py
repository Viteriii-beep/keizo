"""Alertas por correo: por defecto Keizo envía los avisos al correo con el que el cliente se registró.

Desde que se registra ya recibe los informes y alertas en su correo de la cuenta, sin conectar nada. Si
prefiere recibirlos en otro correo (por ejemplo el de su equipo), puede cambiarlo: escribe el correo nuevo,
Keizo le manda un código de 6 dígitos a ese buzón y, al escribirlo, los avisos pasan a ese correo. También
puede pausarlos o volver a su correo de registro cuando quiera. Se envía con services/mailer.py (SMTP, p. ej.
Gmail). Sin SMTP configurado, los avisos por correo quedan en espera.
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

# Acento por gravedad: rojo (extrema), azul (media/verificación), verde (bien), ámbar (sospecha).
_ACCENT = {
    "critical": email_templates.RED,
    "alert": email_templates.RED,
    "medium": email_templates.BLUE,
    "info": email_templates.BLUE,
    "good": email_templates.GREEN,
    "suspect": email_templates.AMBER,
}

logger = logging.getLogger("kaizo.email_alerts")

CODE_TTL = timedelta(minutes=15)
CODE_ATTEMPTS = 5
RESEND_AFTER = timedelta(seconds=45)

APP_NAME = "Keizo"


class EmailAlertError(Exception):
    """Un problema que se le muestra al usuario al cambiar el correo de avisos."""

    def __init__(self, message: str, field: str = "") -> None:
        super().__init__(message)
        self.field = field


def effective_email(user: User | None) -> str | None:
    """El correo donde llegan los avisos: el que el cliente cambió, o si no, el de su registro."""
    if user is None:
        return None
    return user.email_alert or user.email


def is_custom(user: User | None) -> bool:
    """True si el cliente verificó un correo distinto del de su registro."""
    if not (user and user.email_alert and user.email_alert_verified_at):
        return False
    return (user.email_alert or "").strip().lower() != (user.email or "").strip().lower()


def confirmed(user: User | None) -> bool:
    """True si el cliente verificó con un código el correo donde recibe los avisos."""
    return bool(user and user.email_alert_verified_at)


def active(user: User | None) -> bool:
    """Los avisos por correo salen: hay servidor (cartero), el cliente verificó su correo y no está en pausa."""
    return bool(mailer.available() and confirmed(user) and not (user and user.email_alert_paused))


def card_state(user: User, now: datetime | None = None) -> str:
    """code (esperando el PIN) · on / paused (verificado) · off (aún sin verificar: muestra «Verificar»)."""
    now = now or utcnow()
    expires = user.email_alert_code_expires_at
    if user.email_alert_pending and expires is not None and expires > now:
        return "code"
    if not confirmed(user):
        return "off"
    return "paused" if user.email_alert_paused else "on"


def _code() -> str:
    return f"{secrets.randbelow(10**6):06d}"


def _code_hash(user_id: int, email: str, code: str) -> str:
    return hashlib.sha256(f"kaizo-mail|{user_id}|{email}|{code}".encode()).hexdigest()


CODE_SUBJECT = "Tu código para cambiar el correo de avisos de Keizo"
CODE_BODY = (
    "Hola,\n\n"
    "Tu código para recibir los avisos de {app} en este correo es:\n\n"
    "    {code}\n\n"
    "Escríbelo en la página para que tus avisos de seguridad lleguen aquí.\n"
    "Vence en {minutes} minutos. Si no lo pediste, ignora este mensaje.\n\n"
    "— {app}"
)
WELCOME_SUBJECT = "Listo: tus avisos de Keizo llegarán aquí ✓"
WELCOME_BODY = (
    "¡Listo! A partir de ahora {app} te enviará los avisos de seguridad de tu web a este correo.\n\n"
    "Te avisaremos al instante si atacan tu web o si se cae, y cuando todo vuelve a la normalidad.\n"
    "Puedes pausarlos o volver a tu correo de registro cuando quieras desde tu panel.\n\n"
    "— {app}"
)


def start(db: Session, user: User, email: str, now: datetime | None = None) -> str:
    """Envía un código al correo nuevo que el cliente quiere usar para los avisos. Devuelve el correo normalizado."""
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
        email_templates.paragraphs("Usa este código para que tus avisos de seguridad de Keizo lleguen a este correo:")
        + email_templates.code_box(code)
        + email_templates.paragraphs(f"Vence en {minutes} minutos. Si no lo pediste, ignora este mensaje.")
    )
    html_body = email_templates.shell("Tu código de verificación", "Tu código para recibir los avisos de Keizo aquí", inner, badge="Verificación")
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


def send_welcome(email: str) -> None:
    """Correo de bienvenida. Va aparte de confirm() para que el cliente no espere a que salga."""
    welcome = WELCOME_BODY.format(app=APP_NAME)
    inner = email_templates.paragraphs(welcome)
    html_body = email_templates.shell("Tus avisos llegarán aquí", "Tus avisos de Keizo llegarán a este correo", inner, email_templates.GREEN, badge="Conectado")
    mailer.send(email, WELCOME_SUBJECT, welcome, html=html_body)


def cancel(db: Session, user: User) -> None:
    """Deja de esperar el código (cancela el cambio de correo en curso)."""
    user.email_alert_pending = None
    user.email_alert_code_hash = None
    user.email_alert_code_expires_at = None
    user.email_alert_code_attempts = 0
    db.commit()


def reset_to_account(db: Session, user: User) -> None:
    """Vuelve al correo de registro: quita el correo personalizado y cualquier cambio en curso."""
    user.email_alert = None
    user.email_alert_verified_at = None
    user.email_alert_paused = False
    cancel(db, user)


# Alias histórico (la ruta /quitar lo usa): hoy significa "volver al correo de registro".
disconnect = reset_to_account


def set_paused(db: Session, user: User, paused: bool) -> None:
    user.email_alert_paused = paused
    db.commit()


def send_alert(
    user: User,
    subject: str,
    text: str,
    level: str = "info",
    cta_url: str | None = None,
    cta_text: str = "Ver en vivo",
    badge: str | None = None,
) -> bool:
    """Envía un aviso con la marca Keizo al correo de avisos (si está activo). Devuelve si salió.

    level: "critical"/"alert" (rojo), "medium"/"info" (azul), "good" (verde), "suspect" (ámbar).
    cta_url: enlace para el botón (p. ej. el Centro en vivo). badge: etiqueta de estado arriba del título."""
    to = effective_email(user)
    if not active(user) or not to:
        return False
    accent = _ACCENT.get(level, email_templates.BLUE)
    body_text = text
    if cta_url:  # si hay botón, quitamos la línea "Mírala en vivo: …" para no repetir el enlace
        kept = [ln for ln in text.splitlines() if not ln.strip().lower().startswith("mírala en vivo")]
        body_text = "\n".join(kept).strip()
    inner = email_templates.paragraphs(body_text)
    if cta_url:
        inner += email_templates.button(cta_text, cta_url, accent)
    html_body = email_templates.shell(subject, subject, inner, accent, badge=badge)
    sent, _ = mailer.send(to, subject, text, html=html_body)
    return sent


def mask(email: str | None) -> str:
    """Oculta el correo para mostrarlo: a****@dominio.com."""
    if not email or "@" not in email:
        return email or ""
    name, domain = email.split("@", 1)
    shown = name[0] + "****" if name else "****"
    return f"{shown}@{domain}"


NOTICES = {
    "enviado": ("info", "Te enviamos un código a ese correo. Revísalo (mira también Spam) y escríbelo aquí."),
    "conectado": ("ok", "¡Listo! Tus avisos llegarán a este correo."),
    "pausado": ("info", "Avisos por correo en pausa."),
    "reanudado": ("ok", "Avisos por correo reanudados."),
    "registro": ("info", "Tus avisos vuelven a tu correo de registro."),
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
        # Ya conectado, la tarjeta no estorba: solo sale tras una acción o desde el enlace «Cambiar o pausar».
        "visible": state != "on" or bool(error) or notice == "ajustes" or notice in NOTICES,
        "celebrate": state == "on" and notice == "conectado" and not error,
        "email": mask(effective_email(user)),
        "custom": is_custom(user),
        "pending": mask(user.email_alert_pending),
        "resend_in": resend_in,
        "code_minutes": int(CODE_TTL.total_seconds() // 60),
        "notice": text,
        "tone": tone,
    }
