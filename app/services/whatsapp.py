"""Alertas por WhatsApp: Keizo le avisa al dueño mientras defiende su web de un ataque real.

Cómo funciona:
1. El dueño conecta su número desde el Centro en vivo. Con el WhatsApp de Keizo vinculado, escanea un QR
   y le envía a Keizo un mensaje con un código de un solo uso (solo conecta si sale de ese número); si no,
   lo confirma con un PIN que le llega al teléfono. Nadie puede conectar, ni llenar de mensajes, un número ajeno.
2. Cuando empieza un combate real (un atacante que el agente está bloqueando), llega un aviso:
   qué ataque es, quién ataca, qué está haciendo Keizo y el enlace para verlo en vivo.
3. Cuando el atacante se rinde, llega "Amenaza neutralizada" con el resultado. Solo si de verdad se
   bloqueó: en modo monitor nunca se dice que algo se neutralizó.

Para no molestar ni gastar saldo: un combate = un aviso; entre combates de una misma web pasan al
menos SITE_COOLDOWN; y hay un máximo de avisos por persona al día (WHATSAPP_DAILY_LIMIT).

Cómo salen los mensajes (provider()):
- "meta": la API oficial de WhatsApp Business (WHATSAPP_TOKEN). Usa plantillas aprobadas por Meta; sus
  textos están en TEMPLATES (scripts/whatsapp_setup.py las crea).
- "linked": un WhatsApp vinculado por QR desde /admin (services/wa_link.py). Mensajes de texto normales.
- "sms": SMS desde el celular Android del dueño con la app gratuita SMS Gateway (services/sms.py), a cualquier
  número. Opcional: SMS_GATEWAY_* en .env.
- Ninguno: no se puede conectar un número (el código tiene que llegar al teléfono, nunca se muestra en
  pantalla) y los avisos solo se anotan en la ventana del servidor.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import logging
import re
import secrets
import threading
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import refresh_whatsapp, settings
from ..db import utcnow
from ..models import Site, User, WhatsAppMessage
from . import live, sms, wa_link

logger = logging.getLogger("kaizo.whatsapp")

CODE_TTL = timedelta(minutes=10)
CODE_ATTEMPTS = 5
CODES_PER_DAY = 6
RESEND_AFTER = timedelta(seconds=45)
SITE_COOLDOWN = timedelta(minutes=10)  # entre avisos de combates distintos en una misma web
ALERT_WINDOW = timedelta(hours=3)  # hasta cuándo se espera el final de un combate avisado
API_BASE = "https://graph.facebook.com"

# País → código. Guatemala primero: es el mercado inicial.
COUNTRIES: tuple[tuple[str, str], ...] = (
    ("502", "Guatemala"),
    ("503", "El Salvador"),
    ("504", "Honduras"),
    ("505", "Nicaragua"),
    ("506", "Costa Rica"),
    ("507", "Panamá"),
    ("52", "México"),
    ("57", "Colombia"),
    ("51", "Perú"),
    ("593", "Ecuador"),
    ("591", "Bolivia"),
    ("56", "Chile"),
    ("54", "Argentina"),
    ("598", "Uruguay"),
    ("595", "Paraguay"),
    ("58", "Venezuela"),
    ("1", "EE. UU., Canadá y Rep. Dominicana"),
    ("34", "España"),
)
_COUNTRY_CODES = {code for code, _ in COUNTRIES}

# Textos de las plantillas (deben coincidir con las aprobadas por Meta; {{n}} son los datos de cada aviso).
# Meta no aprueba plantillas que empiezan o terminan con un dato: por eso cierran con una frase fija.
TEMPLATES: dict[str, str] = {
    "attack": (
        "🛡️ Keizo está defendiendo {{1}} en este momento.\n\n"
        "Ataque: {{2}}\nAtacante: {{3}}\nRespuesta de Keizo: {{4}}\n\n"
        "Mira la defensa en vivo: {{5}}\n\n"
        "Keizo sigue vigilando tu web."
    ),
    "clear": (
        "✅ Amenaza neutralizada en {{1}}.\n\n"
        "Ataque: {{2}}\nAtacante: {{3}}\nResultado: {{4}}\n\n"
        "Detalles: {{5}}\n\n"
        "Tu web sigue protegida 24/7."
    ),
}
# El texto del código lo fija Meta en las plantillas de autenticación; este es el mismo mensaje como texto normal.
CODE_TEXT = (
    "*{code}* es tu código para conectar tu WhatsApp a Keizo.\n\n"
    "Vence en 10 minutos. Por tu seguridad, no lo compartas con nadie."
)
# Por SMS no hay nombre de remitente: el mensaje dice de quién es.
SMS_CODE_TEXT = "Keizo: {code} es tu código para recibir las alertas de tu web. Vence en 10 minutos. No lo compartas."

_send_lock = threading.Lock()
# Hay algún combate avisado sin cerrar. Al arrancar se revisa una vez; sin combates no se consulta la base.
_open_fights = threading.Event()
_open_fights.set()
_transport: httpx.BaseTransport | None = None  # las pruebas ponen aquí un transporte falso

# Errores de WhatsApp (Meta) que el panel explica con palabras.
TEMPLATE_ERRORS = frozenset({132000, 132001, 132005, 132007, 132012, 132015, 132016})  # plantilla no disponible
NOT_ALLOWED = 131030  # cuenta de prueba de Meta: el número no está en su lista de destinatarios


ERRORS: dict[str, str] = {
    "pais": "Elige el país de tu número.",
    "numero": "Ese número no parece válido. Escríbelo completo, como lo marcarías.",
    "espera": "Ya te enviamos un código. Espera unos segundos antes de pedir otro.",
    "limite": "Pediste demasiados códigos hoy. Intenta mañana.",
    "envio": "No pudimos enviar el código. Revisa el número e intenta de nuevo.",
    "no_autorizado": (
        "WhatsApp Business de Keizo aún está en prueba y este número no está autorizado. Agrégalo en Meta "
        "(WhatsApp → Configuración de la API → Para) y pide el código otra vez."
    ),
    "plantilla": (
        "Meta todavía está aprobando el mensaje del código. Mientras tanto, escribe «hola» desde este número "
        "al WhatsApp de Keizo y pide el código otra vez."
    ),
    "no_disponible": "Todavía no podemos enviar el código a tu teléfono. Intenta de nuevo más tarde.",
    "primero": "Primero escribe tu número para recibir el código.",
    "vencido": "El código venció. Pide uno nuevo.",
    "intentos": "Demasiados intentos. Pide un código nuevo.",
    "codigo": "Ese código no es correcto. Revisa el mensaje de WhatsApp.",
    "muchos": "Demasiados intentos. Espera unos minutos.",
    "cuentas": "Ese número ya está conectado a 3 cuentas de Keizo. Quítalo de alguna antes de conectarlo aquí.",
}


class WhatsAppError(Exception):
    """Un problema que se le muestra al usuario. code es una clave de ERRORS (viaja en la URL, nunca texto libre)."""

    def __init__(self, code: str) -> None:
        super().__init__(ERRORS.get(code, code))
        self.code = code


# ------------------------------------------------------------------ Números
def normalize(country: str, number: str) -> str:
    """'502' + '5555-1234' → '50255551234'. Acepta también el número completo con '+'."""
    digits = re.sub(r"\D", "", number or "")
    if (number or "").strip().startswith(("+", "00")):
        full = digits[2:] if number.strip().startswith("00") else digits
    else:
        code = re.sub(r"\D", "", country or "")
        if code not in _COUNTRY_CODES:
            raise WhatsAppError("pais")
        local = digits.lstrip("0")
        already_full = local.startswith(code) and len(local) >= 11 and len(local) - len(code) >= 8  # ya traía el código
        full = local if already_full else code + local
    if not 8 <= len(full) <= 15 or full.startswith("0"):
        raise WhatsAppError("numero")
    return full


def pretty(number: str | None) -> str:
    """'50255551234' → '+502 5555 1234'."""
    if not number:
        return ""
    code = next((c for c, _ in sorted(COUNTRIES, key=lambda item: -len(item[0])) if number.startswith(c)), "")
    rest = number[len(code) :]
    groups = [rest[max(0, i - 4) : i] for i in range(len(rest), 0, -4)][::-1]
    return f"+{code} {' '.join(groups)}".strip() if code else f"+{number}"


def masked(number: str | None) -> str:
    """'50255551234' → '+502 •••• 1234' (para mostrar sin exponer el número completo)."""
    full = pretty(number)
    if not full:
        return ""
    head, _, _ = full.partition(" ")
    return f"{head} •••• {number[-4:]}" if number else ""


def split(number: str | None) -> tuple[str, str]:
    """'50255551234' → ('502', '5555 1234'), para volver a llenar el formulario."""
    full = pretty(number)
    if not full or not number:
        return "502", ""
    head, _, rest = full.partition(" ")
    code = head.lstrip("+")
    return (code, rest) if code in _COUNTRY_CODES else ("502", "")


# ----------------------------------------------------------------- Envío
def render(kind: str, params: list[str]) -> str:
    text = TEMPLATES[kind]
    for index, value in enumerate(params, start=1):
        text = text.replace("{{" + str(index) + "}}", value)
    return text


def _clean(value: str) -> str:
    """WhatsApp no acepta saltos de línea ni muchos espacios dentro de un dato de plantilla."""
    return re.sub(r"\s{2,}", " ", value.replace("\n", " ").replace("\t", " ")).strip()[:300]


SendResult = tuple[str, str | None, str | None]  # (estado, id del mensaje en WhatsApp, error)


def _post(payload: dict[str, Any]) -> tuple[SendResult, int | None]:
    """Un envío a la API de WhatsApp. Devuelve el resultado y el código de error de Meta, si hubo."""
    url = f"{API_BASE}/{settings.whatsapp_api_version}/{settings.whatsapp_phone_number_id}/messages"
    try:
        with httpx.Client(timeout=15.0, transport=_transport) as client:
            response = client.post(url, json=payload, headers={"Authorization": f"Bearer {settings.whatsapp_token}"})
        data = response.json() if response.content else {}
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("WhatsApp: no se pudo enviar (%s)", exc)
        return ("failed", None, str(exc)[:200]), None
    if response.status_code >= 400:
        error = (data.get("error") or {}) if isinstance(data, dict) else {}
        code = error.get("code") if isinstance(error.get("code"), int) else None
        detail = str(error.get("message") or f"HTTP {response.status_code}")
        if code == 190:
            logger.error("WhatsApp: el token venció o no es válido. Pon uno nuevo en WHATSAPP_TOKEN.")
        logger.warning("WhatsApp rechazó el mensaje (%s): %s", code, detail)
        return ("failed", None, (f"{code}: {detail}" if code else detail)[:200]), code
    message_id = ((data.get("messages") or [{}])[0] or {}).get("id")
    return ("sent", str(message_id) if message_id else None, None), None


def provider() -> str | None:
    """Por dónde salen los mensajes: la API oficial de Meta, el WhatsApp vinculado por QR, o ninguno."""
    refresh_whatsapp()  # recién conectado desde «Conecta Keizo con WhatsApp»: funciona sin reiniciar Keizo
    if settings.whatsapp_live:
        return "meta"
    if wa_link.ready():
        return "linked"
    if sms.configured():
        return "sms"
    return None


def channel() -> str:
    """Cómo le llega el código y los avisos a la persona: por WhatsApp (Meta o vinculado) o por SMS, que es lo
    que se conecta desde Keizo (también mientras todavía no hay nada conectado)."""
    return "whatsapp" if provider() in ("meta", "linked") else "sms"


def available() -> bool:
    """True si un mensaje de WhatsApp puede llegar de verdad al teléfono ahora mismo."""
    return provider() is not None


def _send_linked(to: str, text: str) -> SendResult:
    try:
        return "sent", wa_link.send_text(to, text), None
    except wa_link.LinkError as exc:
        logger.warning("WhatsApp vinculado: no se pudo enviar a %s (%s)", masked(to), exc)
        return "failed", None, str(exc)[:200]


def _send_sms(to: str, text: str) -> SendResult:
    try:
        return "sent", sms.send(to, text), None
    except sms.SmsError as exc:
        logger.warning("SMS: no se pudo enviar a %s (%s)", masked(to), exc)
        return "failed", None, str(exc)[:200]


def _send(to: str, template: str, params: list[str], text: str, code_button: str | None = None) -> SendResult:
    """Envía un mensaje. Con la API de Meta usa la plantilla y, si Meta aún no la aprobó, el mismo mensaje
    como texto (WhatsApp lo permite si la persona le escribió a Keizo en las últimas 24 horas). Con el
    WhatsApp vinculado, el texto directo. Sin ninguno, solo lo anota (el código nunca se anota)."""
    via = provider()
    if via == "linked":
        return _send_linked(to, text)
    if via == "sms":
        return _send_sms(to, SMS_CODE_TEXT.format(code=code_button) if code_button is not None else sms.plain(text))
    if via is None:
        shown = params if code_button is None else ["(código oculto)"]
        logger.warning("WhatsApp sin conectar (no se envió) → %s · %s: %s", masked(to), template, " | ".join(shown))
        return "test", None, None
    components: list[dict[str, Any]] = [{"type": "body", "parameters": [{"type": "text", "text": _clean(p)} for p in params]}]
    if code_button is not None:  # plantilla de autenticación: botón "Copiar código"
        button = [{"type": "text", "text": code_button}]
        components.append({"type": "button", "sub_type": "url", "index": "0", "parameters": button})
    template_body = {"name": template, "language": {"code": settings.whatsapp_lang}, "components": components}
    result, error_code = _post({"messaging_product": "whatsapp", "to": to, "type": "template", "template": template_body})
    if result[0] != "failed" or error_code not in TEMPLATE_ERRORS:
        return result
    logger.warning("WhatsApp: la plantilla %s no está disponible; se envía como texto", template)
    body = {"body": text[:4096], "preview_url": False}
    retry, _ = _post({"messaging_product": "whatsapp", "to": to, "type": "text", "text": body})
    if retry[0] == "failed":
        return "failed", None, f"{result[2]} | {retry[2]}"[:200]
    return retry


def _meta_codes(error: str | None) -> set[int]:
    """Los códigos de error de Meta dentro del texto guardado ('132001: ... | 131047: ...')."""
    return {int(code) for code in re.findall(r"(?:^|\| )(\d{2,6}):", error or "")}


def _record(db: Session, user: User, kind: str, to: str, text: str, result: SendResult, **extra: Any) -> WhatsAppMessage:
    status, provider_id, error = result
    message = WhatsAppMessage(
        user_id=user.id, kind=kind, to_number=to, text=text[:800], status=status, provider_id=provider_id, error=error, **extra
    )
    db.add(message)
    return message


# ---------------------------------------------------------- Conectar número
def _code_hash(user_id: int, number: str, code: str) -> str:
    return hashlib.sha256(f"kaizo-wa|{user_id}|{number}|{code}".encode()).hexdigest()


def new_code() -> str:
    return f"{secrets.randbelow(10**6):06d}"


def start_verification(db: Session, user: User, country: str, number: str, now: datetime | None = None) -> str:
    """Envía el código al WhatsApp de ese número (nunca se muestra en pantalla). Devuelve el número normalizado."""
    now = now or utcnow()
    to = normalize(country, number)
    if not available():
        raise WhatsAppError("no_disponible")
    expires = user.whatsapp_code_expires_at
    if user.whatsapp_pending == to and expires is not None and expires - CODE_TTL > now - RESEND_AFTER:
        raise WhatsAppError("espera")
    codes_today = db.scalar(
        select(func.count())
        .select_from(WhatsAppMessage)
        .where(
            WhatsAppMessage.user_id == user.id,
            WhatsAppMessage.kind == "code",
            WhatsAppMessage.created_at >= now - timedelta(days=1),
        )
    )
    if (codes_today or 0) >= CODES_PER_DAY:
        raise WhatsAppError("limite")
    code = new_code()
    result = _send(to, settings.whatsapp_template_code, [code], CODE_TEXT.format(code=code), code_button=code)
    _record(db, user, "code", to, "Código para conectar WhatsApp a Keizo", result, created_at=now)
    if result[0] != "sent":
        db.commit()
        meta = _meta_codes(result[2])
        raise WhatsAppError("no_autorizado" if NOT_ALLOWED in meta else ("plantilla" if meta & TEMPLATE_ERRORS else "envio"))
    user.whatsapp_pending = to
    user.whatsapp_code_hash = _code_hash(user.id, to, code)
    user.whatsapp_code_expires_at = now + CODE_TTL
    user.whatsapp_code_attempts = 0
    db.commit()
    return to


def confirm(db: Session, user: User, code: str, now: datetime | None = None) -> None:
    now = now or utcnow()
    if not user.whatsapp_pending or not user.whatsapp_code_hash or not user.whatsapp_code_expires_at:
        raise WhatsAppError("primero")
    if user.whatsapp_code_expires_at < now:
        raise WhatsAppError("vencido")
    if (user.whatsapp_code_attempts or 0) >= CODE_ATTEMPTS:
        raise WhatsAppError("intentos")
    user.whatsapp_code_attempts = (user.whatsapp_code_attempts or 0) + 1
    clean = re.sub(r"\D", "", code or "")
    if not hmac.compare_digest(_code_hash(user.id, user.whatsapp_pending, clean), user.whatsapp_code_hash):
        db.commit()
        raise WhatsAppError("codigo")
    notices = _attach(db, user, user.whatsapp_pending, now)  # el código llegó a ese teléfono: el número es suyo
    _send_notices(notices)


# ------------------------------------------------------------- Seguridad del número
# Un número solo se conecta probando que es tuyo (el PIN llegó a ese teléfono o el mensaje del QR salió de él).
# Además: si ese número ya estaba en otra cuenta, se le avisa y puede responder QUITAR; si a una cuenta le
# cambian o le quitan el número, el número anterior recibe un aviso; y un número va en 3 cuentas como máximo.
MAX_ACCOUNTS_PER_NUMBER = 3
OPT_OUT_WORDS = wa_link.OPT_OUT_WORDS
SECURITY_OTHER_ACCOUNT = (
    "🔐 Aviso de seguridad de Keizo\n\n"
    "Este WhatsApp también quedó conectado a otra cuenta de Keizo (webs: {domains}).\n\n"
    "Si fuiste tú, no hagas nada. Si no fuiste tú, responde QUITAR y lo desconectamos de esa cuenta al instante."
)
SECURITY_REPLACED = (
    "🔐 Aviso de seguridad de Keizo\n\n"
    "Los avisos de tu cuenta ahora llegan a otro número ({new}). Este WhatsApp ya no recibirá alertas.\n\n"
    "Si no fuiste tú, entra a Keizo, cambia tu contraseña y vuelve a conectar este número."
)
SECURITY_REMOVED = (
    "🔐 Aviso de seguridad de Keizo\n\n"
    "Este WhatsApp se quitó de tu cuenta de Keizo: ya no recibirás alertas.\n\n"
    "Si no fuiste tú, entra a Keizo, cambia tu contraseña y vuelve a conectarlo."
)
OPT_OUT_DONE = "Listo: desconectamos este WhatsApp de la cuenta de Keizo con las webs {domains}. Ya no recibirás sus avisos."
OPT_OUT_NONE = "Este WhatsApp no está conectado a ninguna cuenta de Keizo."
TOO_MANY_TEXT = (
    "Este número ya está conectado a 3 cuentas de Keizo. Responde QUITAR para desconectarlo de la última, "
    "o quítalo desde Keizo, y vuelve a intentarlo."
)

Notice = tuple[str, str]  # (número, mensaje)


def _domains(db: Session, user: User) -> str:
    domains = list(db.scalars(select(Site.domain).where(Site.user_id == user.id).order_by(Site.id).limit(3)))
    return ", ".join(domains) or "sin webs todavía"


def _accounts_with(db: Session, number: str, but: int | None = None) -> list[User]:
    """Las cuentas que tienen ese número conectado (y confirmado)."""
    query = select(User).where(User.whatsapp_number == number)
    if but is not None:
        query = query.where(User.id != but)
    return [account for account in db.scalars(query) if connected(account)]


def _attach(db: Session, user: User, number: str, now: datetime) -> list[Notice]:
    """Conecta a la cuenta un número ya comprobado. Devuelve los avisos de seguridad que hay que enviar."""
    others = _accounts_with(db, number, but=user.id)
    if len(others) >= MAX_ACCOUNTS_PER_NUMBER:
        raise WhatsAppError("cuentas")
    previous = user.whatsapp_number if connected(user) and user.whatsapp_number != number else None
    user.whatsapp_number = number
    user.whatsapp_verified_at = now
    user.whatsapp_paused = False
    user.whatsapp_test_only = False
    cancel(db, user)
    notices: list[Notice] = []
    if previous:  # alguien cambió el número de esta cuenta: el anterior se entera
        notices.append((previous, SECURITY_REPLACED.format(new=masked(number))))
    if others:  # el mismo número en otra cuenta: su dueño se entera y puede quitarlo
        notices.append((number, SECURITY_OTHER_ACCOUNT.format(domains=_domains(db, user))))
    return notices


def _send_notices(notices: list[Notice]) -> None:
    for to, text in notices:
        result = _send(to, "kaizo_aviso_seguridad", [text], text)
        if result[0] == "failed":
            logger.warning("WhatsApp: no se pudo enviar un aviso de seguridad a %s", masked(to))


def opt_out(db: Session, number: str) -> str:
    """El dueño del número respondió QUITAR: se desconecta de la cuenta que lo conectó por última vez."""
    accounts = sorted(_accounts_with(db, number), key=lambda account: account.whatsapp_verified_at or datetime.min)
    if not accounts:
        return OPT_OUT_NONE
    latest = accounts[-1]
    domains = _domains(db, latest)
    disconnect(db, latest, notify=False)  # la respuesta ya se lo confirma
    logger.info("WhatsApp: %s se desconectó de una cuenta respondiendo QUITAR", masked(number))
    return OPT_OUT_DONE.format(domains=domains)


# ------------------------------------------- Conectar escaneando un QR (con el WhatsApp de Keizo vinculado)
# El QR abre WhatsApp con un mensaje para Keizo que trae un código de un solo uso. La persona toca Enviar y
# queda conectada. Es más seguro que un PIN: WhatsApp garantiza desde qué número sale el mensaje, y solo
# conecta si sale del número que la persona escribió. Keizo nunca tiene acceso a sus chats.
LINK_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # sin 0/O ni 1/I/L: no se confunden
LINK_TEXT = "Hola Keizo, quiero conectar este WhatsApp. Código: {token}"  # corto: el QR sale más simple
_LINK_RE = re.compile(r"\bKZ-?([A-Z2-9]{6})\b")
WELCOME_TEXT = "✅ *Alertas de Keizo activadas*"  # la primera línea del mensaje de bienvenida
LINK_EXPIRED_TEXT = "Ese código ya venció. Abre Keizo y toca Conectar para generar uno nuevo."
LINK_OTHER_NUMBER_TEXT = "Este código es para otro número. Escanéalo desde el WhatsApp del número que escribiste en Keizo."


def _public_link(path: str) -> str:
    """Un enlace a Keizo para el teléfono; vacío si Keizo corre solo en tu computadora (no abriría en el celular)."""
    host = urlsplit(settings.public_url).hostname or ""
    return "" if host in ("127.0.0.1", "localhost", "::1") else f"{settings.public_url}{path}"


def welcome_text(db: Session, user: User) -> str:
    """El mensaje que confirma en el teléfono que todo quedó conectado: qué webs vigila Keizo y qué avisará."""
    domains = list(db.scalars(select(Site.domain).where(Site.user_id == user.id).order_by(Site.id)))
    lines = [f"{WELCOME_TEXT}\nTu WhatsApp quedó conectado correctamente."]
    if domains:
        shown = ", ".join(domains[:5]) + (f" y {len(domains) - 5} más" if len(domains) > 5 else "")
        lines.append(f"🛡️ *Protegiendo:* {shown}")
    lines.append(
        "🔔 *Te avisaremos al instante si:*\n"
        "• Detectamos un ataque a tu web\n"
        "• Tu web deja de responder\n"
        "Y otra vez cuando todo vuelva a la normalidad."
    )
    link = _public_link("/panel")
    if link:
        lines.append(f"📊 *En vivo:* {link}")
    lines.append("🔒 ¿No reconoces esta conexión? Responde *QUITAR* y la cancelamos de inmediato.")
    return "\n\n".join(lines)


def keizo_number() -> str | None:
    """El número del WhatsApp de Keizo (vinculado en /admin): a él se le escribe para conectar."""
    return wa_link.number() if provider() == "linked" else None


def linked_number() -> str | None:
    """El número del WhatsApp de Keizo vinculado por QR: ya conectado, o recién escaneado y terminando de conectar."""
    if keizo_number():
        return keizo_number()
    return None if provider() == "meta" or not settings.whatsapp_link_enabled else wa_link.paired_number()


def is_keizo_number(number: str) -> bool:
    """True si ese número es el mismo WhatsApp de Keizo (vinculado con ese teléfono)."""
    linked = linked_number()
    return bool(linked) and same_number(number, linked or "")


def scan_mode() -> bool:
    """Los clientes conectan su número con un PIN que les llega al WhatsApp (ponen su número → reciben el código
    → lo escriben), igual con el WhatsApp vinculado que con la API de Meta. Antes, con el WhatsApp vinculado se
    conectaban escaneando un QR; ahora se usa siempre el PIN. (Vincular el emisor por QR sigue en /admin.)"""
    return False


def same_number(typed: str, sender: str) -> bool:
    """México (52 → 521) y Argentina (54 → 549) llevan un dígito extra en WhatsApp."""

    def plain(number: str) -> str:
        if len(number) == 13 and number.startswith(("521", "549")):
            return number[:2] + number[3:]
        return number

    return hmac.compare_digest(plain(typed), plain(sender))


def start_link(db: Session, user: User, country: str, number: str, now: datetime | None = None) -> str:
    """Prepara el QR para conectar ese número. Devuelve el número normalizado."""
    now = now or utcnow()
    to = normalize(country, number)
    if not scan_mode():
        raise WhatsAppError("no_disponible")
    user.whatsapp_pending = to
    user.whatsapp_link_token = "KZ-" + "".join(secrets.choice(LINK_ALPHABET) for _ in range(6))
    user.whatsapp_code_hash = None
    user.whatsapp_code_expires_at = now + CODE_TTL
    user.whatsapp_code_attempts = 0
    db.commit()
    return to


def link_url(user: User) -> str:
    """El enlace que abre WhatsApp con el mensaje listo para Keizo (es lo que lleva el QR)."""
    number = keizo_number()
    if not number or not user.whatsapp_link_token:
        return ""
    return f"https://wa.me/{number}?text={quote(LINK_TEXT.format(token=user.whatsapp_link_token))}"


def link_qr_svg(user: User) -> str | None:
    url = link_url(user)
    if not url:
        return None
    try:
        import segno  # viene con neonize, igual que el WhatsApp vinculado
    except ImportError:
        return None
    out = io.BytesIO()
    segno.make_qr(url, error="l").save(out, kind="svg", scale=6, border=2, dark="#0b0b10", light="#ffffff")
    return out.getvalue().decode()


def link_message(db: Session, sender: str, text: str, now: datetime | None = None) -> str | None:
    """Un mensaje que llegó al WhatsApp de Keizo. sender: el número que lo envió (solo dígitos, según WhatsApp).
    Devuelve la respuesta, o None si no trae un código de conexión (no se responde a otras conversaciones)."""
    now = now or utcnow()
    if (text or "").strip().upper() in OPT_OUT_WORDS:
        return opt_out(db, sender)
    found = _LINK_RE.search((text or "").upper())
    if not found:
        return None
    user = db.scalar(select(User).where(User.whatsapp_link_token == f"KZ-{found.group(1)}"))
    expires = user.whatsapp_code_expires_at if user is not None else None
    if user is None or not user.whatsapp_pending or expires is None or expires < now:
        return LINK_EXPIRED_TEXT
    if not same_number(user.whatsapp_pending, sender):
        logger.warning("WhatsApp: un código de conexión llegó desde otro número (%s); no se conectó", masked(sender))
        return LINK_OTHER_NUMBER_TEXT
    try:
        notices = _attach(db, user, sender, now)  # el número tal como lo usa WhatsApp: los avisos llegan seguro
    except WhatsAppError:
        return TOO_MANY_TEXT
    logger.info("WhatsApp conectado escaneando el QR: %s", masked(sender))
    _send_notices(notices)
    return welcome_text(db, user)


def connect_direct(db: Session, user: User, number: str, now: datetime | None = None) -> None:
    """Conecta al instante, sin QR, el mismo número del WhatsApp de Keizo. Solo en tu computadora (routes/whatsapp.py
    lo exige): ese WhatsApp se vinculó escaneando con tu teléfono, así que ya está probado que es tuyo. WhatsApp no
    suena con los mensajes a uno mismo: llegan al chat «Tú»."""
    keizo = linked_number()
    if not keizo or not same_number(number, keizo):
        raise WhatsAppError("no_disponible")
    notices = _attach(db, user, keizo, now or utcnow())
    # Recién escaneado, WhatsApp tarda unos segundos en terminar de conectar: la cuenta ya quedó conectada y
    # la bienvenida (y cualquier aviso de seguridad) sale en cuanto conecte, sin hacer esperar a la persona.
    for to, text in [(keizo, welcome_text(db, user)), *notices]:
        try:
            wa_link.send_text_soon(to, text)
        except wa_link.LinkError as exc:
            logger.warning("WhatsApp vinculado: no se pudo enviar a %s (%s)", masked(to), exc)


def handle_link_message(sender: str, text: str) -> str | None:
    """Para el WhatsApp vinculado (services/wa_link.py), con su propia sesión de base de datos."""
    from ..db import SessionLocal

    with SessionLocal() as db:
        return link_message(db, sender, text)


def cancel(db: Session, user: User) -> None:
    """Olvida el número que estaba esperando su código o su mensaje."""
    user.whatsapp_pending = None
    user.whatsapp_code_hash = None
    user.whatsapp_link_token = None
    user.whatsapp_code_expires_at = None
    user.whatsapp_code_attempts = None
    db.commit()


def disconnect(db: Session, user: User, notify: bool = True) -> None:
    """Quita el número. Si estaba conectado, le llega un aviso de seguridad (por si no fue su dueño)."""
    removed = user.whatsapp_number if connected(user) else None
    if removed and notify:
        _send_notices([(removed, SECURITY_REMOVED)])
    user.whatsapp_number = None
    user.whatsapp_verified_at = None
    user.whatsapp_paused = None
    user.whatsapp_test_only = None
    cancel(db, user)


def set_paused(db: Session, user: User, paused: bool) -> None:
    user.whatsapp_paused = paused
    db.commit()


def connected(user: User | None) -> bool:
    """Número confirmado con un código que llegó a ese teléfono. Los que se confirmaron en la versión de prueba
    (con el código en pantalla) no cuentan: se confirman otra vez."""
    return bool(user and user.whatsapp_number and user.whatsapp_verified_at and not user.whatsapp_test_only)


# ------------------------------------------------------------------ Avisos
def _link(site: Site) -> str:
    return f"{settings.public_url}/panel/sitios/{site.id}#en-vivo"


def _alerts_today(db: Session, user: User, now: datetime) -> int:
    return int(
        db.scalar(
            select(func.count())
            .select_from(WhatsAppMessage)
            .where(
                WhatsAppMessage.user_id == user.id,
                WhatsAppMessage.kind.in_(("attack", "clear", "down", "up")),
                WhatsAppMessage.created_at >= now - timedelta(days=1),
            )
        )
        or 0
    )


def _can_alert(db: Session, user: User | None, now: datetime) -> bool:
    return bool(
        user is not None
        and connected(user)
        and not user.whatsapp_paused
        and _alerts_today(db, user, now) < settings.whatsapp_daily_limit
    )


def _response_text(fight: dict[str, Any]) -> str:
    steps = fight["steps"]
    text = str(steps["block"]["text"])
    if fight["ban"]["active"]:
        text += " " + str(steps["ban"]["text"])
    return text


def alert_attacks(db: Session, site: Site, now: datetime | None = None) -> WhatsAppMessage | None:
    """Avisa del combate que acaba de empezar en la web (uno a la vez, nunca dos veces el mismo)."""
    now = now or utcnow()
    from . import email_alerts  # import tardío: evita cualquier ciclo de importación

    user = db.get(User, site.user_id)
    wa_on = _can_alert(db, user, now)
    email_on = email_alerts.active(user)
    if user is None or not (wa_on or email_on):
        return None
    with _send_lock:  # dos reportes del agente al mismo tiempo no deben mandar dos avisos
        fights = [f for f in live.engagements(db, site, now) if f["active"]]
        if not fights:
            return None
        recent = db.scalar(
            select(func.max(WhatsAppMessage.created_at)).where(
                WhatsAppMessage.site_id == site.id, WhatsAppMessage.kind == "attack", WhatsAppMessage.status != "failed"
            )
        )
        if recent is not None and recent > now - SITE_COOLDOWN:
            return None  # ya avisamos hace poco de esta web: no se llena el teléfono de mensajes
        fight = fights[0]
        params = [site.domain, f"{fight['label']} ({fight['severity_label']})", fight["ip"], _response_text(fight), _link(site)]
        body = render("attack", params)
        result = _send(user.whatsapp_number or "", settings.whatsapp_template_attack, params, body) if wa_on else ("test", None, None)
        if email_on:
            email_alerts.send_alert(user, f"Ataque en curso en {site.domain}", body, level="alert", cta_url=_link(site))
        message = _record(
            db,
            user,
            "attack",
            user.whatsapp_number or "",
            body,
            result,
            site_id=site.id,
            client_ip=fight["ip"],
            created_at=now,
        )
        db.commit()
        _open_fights.set()
        return message


def _duration(seconds: float) -> str:
    minutes = int(seconds // 60)
    if minutes < 1:
        return "menos de 1 min"
    if minutes < 60:
        return f"{minutes} min"
    return f"{minutes // 60} h {minutes % 60} min"


def follow_open_fights() -> None:
    """Cada pocos segundos, pero solo toca la base mientras haya un combate avisado sin cerrar."""
    from ..db import SessionLocal

    if not _open_fights.is_set():
        return
    _open_fights.clear()  # follow_up lo vuelve a marcar si alguno sigue atacando
    try:
        with SessionLocal() as db:
            follow_up(db)
    except Exception:
        _open_fights.set()
        raise


def follow_up(db: Session, now: datetime | None = None, site_id: int | None = None) -> int:
    """Cuando el atacante de un combate avisado se rinde, avisa "Amenaza neutralizada" con el resultado."""
    now = now or utcnow()
    query = select(WhatsAppMessage).where(
        WhatsAppMessage.kind == "attack",
        WhatsAppMessage.resolved_at.is_(None),
        WhatsAppMessage.created_at >= now - ALERT_WINDOW,
    )
    if site_id is not None:
        query = query.where(WhatsAppMessage.site_id == site_id)
    sent = 0
    retreat = timedelta(seconds=live.RETREAT_SECONDS)
    for alert in db.scalars(query).all():
        site = db.get(Site, alert.site_id) if alert.site_id else None
        if site is None or not alert.client_ip:
            alert.resolved_at = now
            continue
        fight = live.attacker_engagement(db, site, alert.client_ip, alert.created_at - live.ENGAGE_LOOKBACK, now)
        if fight is not None and now - fight["last_dt"] < retreat:
            _open_fights.set()
            continue  # sigue atacando
        alert.resolved_at = now
        user = db.get(User, alert.user_id)
        if fight is None or fight["blocked"] == 0 or user is None or not _can_alert(db, user, now):
            continue  # en modo monitor nunca se dice que algo se neutralizó
        result_text = (
            f"{fight['blocked']} {'intento bloqueado' if fight['blocked'] == 1 else 'intentos bloqueados'} "
            f"en {_duration((fight['last_dt'] - fight['first_dt']).total_seconds())}."
        )
        if fight["ban"]["active"]:
            result_text += f" Su IP quedó expulsada{' ' + fight['ban']['length'] if fight['ban']['length'] else ''}."
        result_text += " Ningún intento llegó a tu web." if fight["blocked"] == fight["count"] else ""
        params = [site.domain, f"{fight['label']} ({fight['severity_label']})", fight["ip"], result_text, _link(site)]
        result = _send(user.whatsapp_number or "", settings.whatsapp_template_clear, params, render("clear", params))
        _record(
            db,
            user,
            "clear",
            user.whatsapp_number or "",
            render("clear", params),
            result,
            site_id=site.id,
            client_ip=fight["ip"],
            created_at=now,
        )
        sent += 1
    db.commit()
    return sent


# ----------------------------------------- Web caída / de vuelta (vigilancia 24/7, también sin el agente)
STATUS_TEXT = {
    "down": (
        "🔴 Tu web {domain} no responde.\n\n"
        "Keizo la revisó {checks} veces seguidas y no cargó ({detail}). Te avisaremos apenas vuelva."
    ),
    "up": "🟢 {domain} volvió a estar en línea.\n\nEstuvo caída {detail}. Keizo sigue vigilándola 24/7.",
}
DOWN_COOLDOWN = timedelta(minutes=30)  # si se cae y vuelve seguido, un aviso basta


def alert_status(
    db: Session, site: Site, kind: str, detail: str = "", checks: int = 2, now: datetime | None = None
) -> WhatsAppMessage | None:
    """Avisa cuando la vigilancia 24/7 confirma que la web se cayó, y cuando vuelve (solo si se avisó la caída).
    kind: "down" (detail = qué falló) o "up" (detail = cuánto duró)."""
    now = now or utcnow()
    from . import email_alerts  # import tardío: evita cualquier ciclo de importación

    user = db.get(User, site.user_id)
    wa_on = _can_alert(db, user, now)
    email_on = email_alerts.active(user)
    if user is None or not (wa_on or email_on):
        return None

    def last(of: str) -> datetime | None:
        return db.scalar(
            select(func.max(WhatsAppMessage.created_at)).where(
                WhatsAppMessage.site_id == site.id, WhatsAppMessage.kind == of, WhatsAppMessage.status != "failed"
            )
        )

    last_down = last("down")
    if kind == "down" and last_down is not None and last_down > now - DOWN_COOLDOWN:
        return None
    if kind == "up":
        last_up = last("up")
        if last_down is None or (last_up is not None and last_up >= last_down):
            return None  # nunca avisamos esa caída: tampoco "volvió"
    text = STATUS_TEXT[kind].format(domain=site.domain, checks=checks, detail=detail or "sin respuesta")
    link = _public_link(f"/panel/sitios/{site.id}#en-vivo")
    if link:
        text += f"\n\nMírala en vivo: {link}"
    template = "kaizo_web_caida" if kind == "down" else "kaizo_web_en_linea"
    result = _send(user.whatsapp_number or "", template, [site.domain, detail, link], text) if wa_on else ("test", None, None)
    if email_on:
        subject = f"Tu web {site.domain} está caída" if kind == "down" else f"Tu web {site.domain} volvió a estar en línea"
        email_alerts.send_alert(user, subject, text, level="alert" if kind == "down" else "good", cta_url=link or None)
    message = _record(db, user, kind, user.whatsapp_number or "", text, result, site_id=site.id, created_at=now)
    db.commit()
    return message


def status_changed(site_id: int, kind: str, detail: str, checks: int) -> None:
    """Desde la vigilancia 24/7 (services/monitor.py), con su propia sesión. Un aviso que falla nunca la detiene."""
    from ..db import SessionLocal

    try:
        with SessionLocal() as db:
            site = db.get(Site, site_id)
            if site is not None:
                alert_status(db, site, kind, detail, checks)
    except Exception:
        logger.exception("WhatsApp: falló el aviso de web caída o de vuelta")


def process_site(site_id: int) -> None:
    """Después de cada reporte del agente con ataques nuevos (en segundo plano)."""
    from ..db import SessionLocal

    try:
        with SessionLocal() as db:
            site = db.get(Site, site_id)
            if site is not None:
                alert_attacks(db, site)
    except Exception:  # un aviso que falla nunca debe afectar la protección
        logger.exception("WhatsApp: falló el aviso de ataque")


# ---------------------------------------------------------- Para el panel
NOTICES = {  # "enviado" no lleva aviso: el paso del código ya lo dice
    "conectado": ("ok", "¡Listo! Tu número está conectado. Te avisaremos al instante si atacan tu web."),
    "pausado": ("ok", "Alertas en pausa. Keizo sigue protegiendo tu web igual."),
    "reanudado": ("ok", "Alertas reanudadas."),
    "quitado": ("ok", "Quitamos tu número. Ya no recibirás alertas."),
}


def card_state(user: User, scan: bool, now: datetime | None = None) -> str:
    """on / paused (conectado) · scan (esperando el mensaje del QR) · code (esperando el PIN) · off."""
    now = now or utcnow()
    expires = user.whatsapp_code_expires_at
    if connected(user):
        return "paused" if user.whatsapp_paused else "on"
    if not user.whatsapp_pending or expires is None or expires <= now:
        return "off"
    if user.whatsapp_link_token:
        return "scan" if scan else "off"  # el WhatsApp de Keizo se desvinculó: el QR ya no serviría
    return "code"


def panel_state(
    db: Session, user: User, site: Site, notice: str = "", error_code: str = "", activate: str = ""
) -> dict[str, Any]:
    """activate: el número que escribiste, cuando en tu computadora falta activar el WhatsApp de Keizo (la
    tarjeta muestra ese QR y, al vincularlo, sigue sola con ese número)."""
    now = utcnow()
    expires = user.whatsapp_code_expires_at
    reverify = bool(user.whatsapp_number and user.whatsapp_verified_at and not connected(user))
    scan = scan_mode()
    state = card_state(user, scan, now)
    if activate and state == "off" and not available():
        state = "activate"
    tone, text = NOTICES.get(notice, ("", ""))
    if error_code in ERRORS:
        tone, text = "error", ERRORS[error_code]
    elif reverify and state == "off" and not text:
        tone, text = "info", "Confirma tu número una vez más: ahora el código llega a tu teléfono."
    resend_in = 0
    if state == "code" and expires is not None:
        resend_in = max(0, int(((expires - CODE_TTL + RESEND_AFTER) - now).total_seconds()) + 1)
    country, local = split(user.whatsapp_pending or user.whatsapp_number)
    return {
        "state": state,
        "number": masked(user.whatsapp_number),
        "pending": pretty(user.whatsapp_pending),
        "pending_full": f"+{user.whatsapp_pending}" if user.whatsapp_pending else "",
        "country": country,
        "local": local,
        "countries": COUNTRIES,
        "available": available(),
        "channel": channel(),  # "sms" o "whatsapp": los textos de la tarjeta dicen por dónde llega
        "scan": scan,  # se conecta escaneando un QR (sin PIN)
        "celebrate": notice == "conectado" and state in ("on", "paused"),  # «¡WhatsApp conectado!» una vez
        "activate": f"+{activate}" if state == "activate" else "",
        "activate_pretty": pretty(activate) if state == "activate" else "",
        "wa_url": link_url(user) if state == "scan" else "",
        "qr_url": f"/panel/whatsapp/qr.svg?t={int(expires.timestamp())}" if state == "scan" and expires else "",
        "resend_in": resend_in,
        "code_minutes": int(CODE_TTL.total_seconds() // 60),
        "notice": text,
        "tone": tone,
        "last": live.last_whatsapp(db, site),
    }
