"""Conectar Keizo con la API oficial de WhatsApp Business (Meta), opcional (por consola: scripts/whatsapp_setup.py).

Comprueba con Meta el token, el identificador del número y el de la cuenta, crea los 3 mensajes de Keizo
(plantillas) y los guarda en .env. Keizo los toma al instante (config.refresh_whatsapp), sin reiniciarlo. El token
nunca se muestra ni se escribe en el registro. Lo normal en Keizo es el SMS desde tu celular (services/sms.py).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from .. import config
from ..config import settings
from .whatsapp import TEMPLATES

logger = logging.getLogger(__name__)

META_APPS = "https://developers.facebook.com/apps"
_transport: httpx.BaseTransport | None = None  # las pruebas simulan la API de Meta aquí

# Datos de ejemplo que Meta pide para revisar cada plantilla.
EXAMPLES = {
    "attack": [
        "mitienda.com",
        "Inyección SQL (Crítico)",
        "203.0.113.9",
        "3 intentos rechazados · acceso denegado (403).",
        "https://kaizo.app/panel/sitios/1#en-vivo",
    ],
    "clear": [
        "mitienda.com",
        "Inyección SQL (Crítico)",
        "203.0.113.9",
        "3 intentos bloqueados en 2 min. Su IP quedó expulsada 15 min.",
        "https://kaizo.app/panel/sitios/1#en-vivo",
    ],
}
BAD_TOKEN, BAD_ID = 190, 100


class SetupError(Exception):
    """Un problema con los datos pegados, explicado en palabras simples. field: el campo a corregir."""

    def __init__(self, message: str, field: str = "") -> None:
        super().__init__(message)
        self.field = field


@dataclass
class SetupResult:
    number: str  # el número desde el que Keizo envía, como lo muestra Meta
    name: str
    templates: dict[str, str] = field(default_factory=dict)  # tipo → estado en Meta (APPROVED, PENDING…)

    @property
    def code_ready(self) -> bool:
        return self.templates.get("code") == "APPROVED"


def template_payload(kind: str) -> dict[str, Any]:
    """La plantilla de Meta para cada mensaje de Keizo: el código (autenticación) y los dos avisos (utilidad)."""
    if kind == "code":
        return {
            "name": settings.whatsapp_template_code,
            "language": settings.whatsapp_lang,
            "category": "AUTHENTICATION",
            "message_send_ttl_seconds": 600,
            "components": [
                {"type": "BODY", "add_security_recommendation": True},
                {"type": "FOOTER", "code_expiration_minutes": 10},
                {"type": "BUTTONS", "buttons": [{"type": "OTP", "otp_type": "COPY_CODE", "text": "Copiar código"}]},
            ],
        }
    name = settings.whatsapp_template_attack if kind == "attack" else settings.whatsapp_template_clear
    return {
        "name": name,
        "language": settings.whatsapp_lang,
        "category": "UTILITY",
        "components": [{"type": "BODY", "text": TEMPLATES[kind], "example": {"body_text": [EXAMPLES[kind]]}}],
    }


class _Meta:
    def __init__(self, token: str) -> None:
        self.client = httpx.Client(
            base_url=f"https://graph.facebook.com/{settings.whatsapp_api_version}/",
            timeout=20.0,
            headers={"Authorization": f"Bearer {token}"},
            transport=_transport,
        )

    def call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        """Devuelve la respuesta de Meta, o (código de error, mensaje) dentro de un MetaError."""
        try:
            response = self.client.request(method, path, **kwargs)
            data = response.json() if response.content else {}
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("Configurar WhatsApp: sin conexión con Meta (%s)", type(exc).__name__)
            raise SetupError("No hubo conexión con Meta. Revisa tu internet e inténtalo otra vez.") from None
        if response.status_code >= 400:
            error = (data.get("error") or {}) if isinstance(data, dict) else {}
            code = error.get("code") if isinstance(error.get("code"), int) else None
            raise _MetaError(code, str(error.get("error_user_msg") or error.get("message") or f"HTTP {response.status_code}"))
        return data if isinstance(data, dict) else {}


class _MetaError(Exception):
    def __init__(self, code: int | None, message: str) -> None:
        super().__init__(message)
        self.code = code


def _clean(token: str, phone_id: str, waba_id: str) -> tuple[str, str, str]:
    token = token.strip()
    phone_id, waba_id = re.sub(r"\D", "", phone_id), re.sub(r"\D", "", waba_id)
    if not re.fullmatch(r"[A-Za-z0-9_\-.|]{20,1024}", token):
        raise SetupError("Ese token no parece completo. Cópialo otra vez con el botón «Copiar» de Meta.", "token")
    if len(phone_id) < 8:
        raise SetupError("Falta el identificador del número de teléfono (son solo números).", "phone_id")
    if len(waba_id) < 8:
        raise SetupError("Falta el identificador de la cuenta de WhatsApp Business (son solo números).", "waba_id")
    return token, phone_id, waba_id


def _templates(meta: _Meta, waba_id: str) -> dict[str, str]:
    try:
        listed = meta.call("GET", f"{waba_id}/message_templates", params={"fields": "name,language,status", "limit": 200})
    except _MetaError as exc:
        if exc.code == BAD_ID:
            raise SetupError(
                "El identificador de la cuenta de WhatsApp Business no es correcto. Cópialo otra vez de "
                "«Configuración de la API».",
                "waba_id",
            ) from None
        raise SetupError(f"Meta no dejó revisar los mensajes de Keizo: {exc}", "waba_id") from None
    existing = {(t.get("name"), t.get("language")): str(t.get("status", "")) for t in listed.get("data", [])}
    statuses: dict[str, str] = {}
    for kind in ("code", "attack", "clear"):
        payload = template_payload(kind)
        status = existing.get((payload["name"], payload["language"]))
        if status is None:
            try:
                status = str(meta.call("POST", f"{waba_id}/message_templates", json=payload).get("status", "PENDING"))
            except _MetaError as exc:  # sin la plantilla Keizo igual envía texto (ventana de 24 h)
                logger.warning("Configurar WhatsApp: no se pudo crear la plantilla %s (%s)", payload["name"], exc.code)
                status = "ERROR"
        statuses[kind] = status
    return statuses


def configure(token: str, phone_id: str, waba_id: str) -> SetupResult:
    """Comprueba los 3 datos con Meta, crea los mensajes de Keizo y los guarda. SetupError si algo no cuadra."""
    token, phone_id, waba_id = _clean(token, phone_id, waba_id)
    meta = _Meta(token)
    try:
        phone = meta.call("GET", phone_id, params={"fields": "display_phone_number,verified_name"})
    except _MetaError as exc:
        if exc.code == BAD_TOKEN:
            raise SetupError(
                "Meta no aceptó el token: venció o se copió incompleto. Genera uno nuevo y pégalo.", "token"
            ) from None
        if exc.code == BAD_ID:
            raise SetupError(
                "El identificador del número de teléfono no es correcto. Cópialo otra vez de «Configuración de la API».",
                "phone_id",
            ) from None
        raise SetupError(f"Meta respondió: {exc}") from None
    templates = _templates(meta, waba_id)
    config.save_env({"WHATSAPP_TOKEN": token, "WHATSAPP_PHONE_NUMBER_ID": phone_id, "WHATSAPP_BUSINESS_ACCOUNT_ID": waba_id})
    config.refresh_whatsapp()
    logger.info("WhatsApp conectado a la API oficial: Keizo envía desde %s", phone.get("display_phone_number"))
    return SetupResult(str(phone.get("display_phone_number") or ""), str(phone.get("verified_name") or ""), templates)
