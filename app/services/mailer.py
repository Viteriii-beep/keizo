"""Envío de correos por SMTP (p. ej. Gmail con una «contraseña de aplicación»).

Se configura con variables de entorno (ver app/config.py): SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS y
MAIL_FROM. Con Gmail: host smtp.gmail.com, puerto 465 (SSL) o 587 (STARTTLS), usuario = tu correo, contraseña
= la de aplicación de 16 letras. Sin configurar, Keizo queda en «modo prueba»: el correo se anota en la ventana
del servidor en vez de enviarse (nunca falla por esto).

Todo es defensivo: un fallo de correo nunca debe tumbar el servidor ni cortar una alerta.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from ..config import settings

logger = logging.getLogger("kaizo.mailer")

SEND_TIMEOUT = 20  # segundos


def available() -> bool:
    """True si hay un servidor SMTP configurado y se puede enviar de verdad."""
    return settings.mail_enabled


def _from() -> str:
    """La dirección remitente (MAIL_FROM si está; si no, el usuario SMTP)."""
    return settings.mail_from or settings.smtp_user or ""


def send(to: str, subject: str, text: str, html: str | None = None) -> tuple[bool, str | None]:
    """Envía un correo. Devuelve (enviado, error). En modo prueba (sin SMTP) solo lo registra y devuelve (False,…)."""
    sender = _from()
    if not available() or not sender:
        logger.info("Correo en modo prueba (no se envió) → %s · %s", to, subject)
        return False, "sin_smtp"
    message = EmailMessage()
    message["From"] = formataddr((settings.mail_from_name or "Keizo", sender))
    message["To"] = to
    message["Subject"] = subject
    message["Message-ID"] = make_msgid()
    message.set_content(text)
    if html:
        message.add_alternative(html, subtype="html")
    host = settings.smtp_host or ""
    port = settings.smtp_port
    try:
        context = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=SEND_TIMEOUT, context=context) as smtp:
                smtp.login(settings.smtp_user or sender, settings.smtp_password or "")
                smtp.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=SEND_TIMEOUT) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.login(settings.smtp_user or sender, settings.smtp_password or "")
                smtp.send_message(message)
        return True, None
    except Exception as exc:  # un fallo de correo nunca tumba nada
        logger.warning("Correo: no se pudo enviar a %s (%s)", to, exc)
        return False, str(exc)[:200]
