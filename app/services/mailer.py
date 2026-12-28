"""Envío de correos: por el script de Google conectado en /admin (HTTPS) o por SMTP (ver mail_config.py).

Todo es defensivo: un fallo de correo nunca debe tumbar el servidor ni cortar una alerta.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

import httpx

from ..config import settings
from . import mail_config

logger = logging.getLogger("kaizo.mailer")

SEND_TIMEOUT = 30  # segundos
_transport: httpx.BaseTransport | None = None  # las pruebas ponen aquí un transporte falso


def available() -> bool:
    """True si hay correo configurado y se puede enviar."""
    return mail_config.enabled()


def send_script(url: str, token: str, to: str, subject: str, text: str, html: str | None = None) -> tuple[bool, str | None]:
    """Envía por el script de Google. Devuelve (enviado, error)."""
    payload = {"token": token, "to": to, "subject": subject, "text": text, "html": html or "", "name": settings.mail_from_name}
    try:
        # Google responde con una redirección a la respuesta del script: hay que seguirla.
        with httpx.Client(timeout=SEND_TIMEOUT, follow_redirects=True, transport=_transport) as client:
            response = client.post(url, json=payload)
    except httpx.HTTPError as exc:
        error = f"Google no respondió ({type(exc).__name__})"
    else:
        try:
            data = response.json()
        except ValueError:
            data = None
        if isinstance(data, dict) and data.get("ok") is True:
            return True, None
        if isinstance(data, dict):
            error = str(data.get("error") or "error desconocido")[:200]
        else:  # una página de Google (inicio de sesión o error) en vez de la respuesta del script
            error = f"Google no ejecutó el script (HTTP {response.status_code}). Revisa que el acceso sea «Cualquier persona»"
    logger.warning("Correo (Google): no se pudo enviar (%s)", error)
    return False, error


def _send_smtp(to: str, subject: str, text: str, html: str | None) -> tuple[bool, str | None]:
    sender = settings.mail_from or settings.smtp_user or ""
    message = EmailMessage()
    message["From"] = formataddr((settings.mail_from_name or "Keizo", sender))
    message["To"] = to
    message["Subject"] = subject
    message["Message-ID"] = make_msgid()
    message.set_content(text)
    if html:
        message.add_alternative(html, subtype="html")
    host, port = settings.smtp_host or "", settings.smtp_port
    try:
        context = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=SEND_TIMEOUT, context=context) as smtp:
                smtp.login(settings.smtp_user or sender, settings.smtp_password or "")
                smtp.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=SEND_TIMEOUT) as smtp:
                smtp.starttls(context=context)
                smtp.login(settings.smtp_user or sender, settings.smtp_password or "")
                smtp.send_message(message)
        return True, None
    except Exception as exc:  # un fallo de correo nunca tumba nada
        logger.warning("Correo (SMTP): no se pudo enviar (%s)", exc)
        return False, str(exc)[:200]


def send(to: str, subject: str, text: str, html: str | None = None) -> tuple[bool, str | None]:
    """Envía un correo. Devuelve (enviado, error)."""
    cfg = mail_config.get()
    if cfg["script_url"] and cfg["script_token"]:
        return send_script(cfg["script_url"], cfg["script_token"], to, subject, text, html)
    if mail_config.smtp_ready():
        return _send_smtp(to, subject, text, html)
    logger.info("Correo sin configurar: no se envió «%s»", subject)
    return False, "sin_config"
