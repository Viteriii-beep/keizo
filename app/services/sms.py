"""SMS desde tu propio celular Android, con la app gratuita y de código abierto «SMS Gateway for Android»
(sms-gate.app). Sin Facebook ni cuentas pagadas: los mensajes salen de tu chip, a cualquier número (Android,
iPhone o celular básico). Cuesta lo que tu operador cobre por SMS.

Dos formas de hablar con la app (las dos con el usuario y la contraseña que ella muestra):
- Servidor en la nube (lo normal): https://api.sms-gate.app/3rdparty/v1 → POST /messages. Funciona aunque el
  celular esté con datos móviles y aunque Keizo esté publicado en internet.
- Servidor local: http://<ip-del-celular>:8080 → POST /message. Solo con el celular en la misma red Wi-Fi.

Opcional y solo del dueño: SMS_GATEWAY_USER, SMS_GATEWAY_PASSWORD y SMS_GATEWAY_URL en .env (Keizo los toma
sin reiniciarse). Los clientes nunca ven nada de esto: solo escriben su número y reciben el PIN.
"""

from __future__ import annotations

import re

import httpx

from .. import config

CLOUD_URL = "https://api.sms-gate.app/3rdparty/v1"
_transport: httpx.BaseTransport | None = None  # las pruebas simulan la app aquí
_EMOJI = re.compile("[\U0001f000-\U0001faff☀-➿️‍]")


class SmsError(Exception):
    pass


def configured() -> bool:
    settings = config.settings
    return bool(settings.sms_gateway_user and settings.sms_gateway_password)


def _base() -> str:
    return (config.settings.sms_gateway_url or CLOUD_URL).rstrip("/")


def _send_path(base: str) -> str:
    return "/messages" if "/3rdparty/" in base else "/message"  # la nube usa plural; el servidor local, singular


def plain(text: str) -> str:
    """El mismo mensaje sin emojis ni formato de WhatsApp (*negrita*): más corto y barato por SMS."""
    text = _EMOJI.sub("", text).replace("*", "")
    lines = [line.strip() for line in text.splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def send(to: str, text: str) -> str | None:
    """Envía un SMS a 'to' (solo dígitos con código de país). Devuelve el id del mensaje en la app."""
    settings = config.settings
    if not configured():
        raise SmsError("SMS sin configurar")
    base = _base()
    body = {"textMessage": {"text": text[:1500]}, "phoneNumbers": [f"+{to}"]}
    auth = (settings.sms_gateway_user or "", settings.sms_gateway_password or "")
    try:
        with httpx.Client(timeout=20.0, transport=_transport) as client:
            response = client.post(base + _send_path(base), json=body, auth=auth)
    except httpx.HTTPError as exc:
        raise SmsError(f"sin conexión con la app de SMS ({type(exc).__name__})") from None
    if response.status_code in (401, 403):
        raise SmsError("la app de SMS rechazó el usuario o la contraseña")
    if response.status_code >= 400:
        raise SmsError(f"la app de SMS respondió HTTP {response.status_code}")
    try:
        data = response.json() if response.content else {}
    except ValueError:
        data = {}
    message_id = data.get("id") if isinstance(data, dict) else None
    return str(message_id) if message_id else None
