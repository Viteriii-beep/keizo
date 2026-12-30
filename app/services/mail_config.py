"""Desde dónde envía Keizo sus correos: un script de Google (HTTPS) o SMTP.

El plan gratuito de Render bloquea los puertos SMTP (25, 465 y 587), así que ahí se envía con un pequeño
script de Google Apps Script instalado en el Gmail de Keizo: recibe el correo por HTTPS y lo manda desde ese
mismo Gmail. El dueño lo conecta una vez en /admin y queda guardado en la tabla app_settings. SMTP (variables
SMTP_*) sigue sirviendo en local o en un plan de pago.
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import time

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import AppSetting

logger = logging.getLogger("kaizo.mail_config")

_PREFIX = "mail."
# Solo se aceptan direcciones de Google: el servidor nunca llama a otra URL desde este ajuste.
SCRIPT_URL_RE = re.compile(r"https://script\.google\.com/macros/s/[A-Za-z0-9_-]{20,200}/exec")

SCRIPT_CODE = """const CLAVE = '{token}';

function doPost(e) {{
  let r;
  try {{
    const d = JSON.parse(e.postData.contents);
    if (d.token !== CLAVE) throw new Error('clave incorrecta');
    MailApp.sendEmail({{to: d.to, subject: d.subject, body: d.text, htmlBody: d.html || undefined, name: d.name}});
    r = {{ok: true}};
  }} catch (err) {{
    r = {{ok: false, error: String(err.message || err)}};
  }}
  return ContentService.createTextOutput(JSON.stringify(r)).setMimeType(ContentService.MimeType.JSON);
}}
"""


# Render consulta /health sin parar: sin esta memoria, la base gratuita (Neon) no descansaría nunca.
REMEMBER_FOR = 6 * 60 * 60  # segundos
_remembered: tuple[float, dict[str, str]] | None = None


def _forget() -> None:
    global _remembered
    _remembered = None


def _load() -> dict[str, str]:
    """Los ajustes guardados en la base. Nunca lanza: si falla, devuelve vacío (y no lo recuerda)."""
    global _remembered
    from ..db import SessionLocal

    remembered = _remembered
    if remembered is not None and time.monotonic() - remembered[0] < REMEMBER_FOR:
        return dict(remembered[1])
    try:
        with SessionLocal() as db:
            rows = db.scalars(select(AppSetting).where(AppSetting.key.startswith(_PREFIX))).all()
            saved = {row.key.removeprefix(_PREFIX): row.value or "" for row in rows}
        _remembered = (time.monotonic(), saved)
        return dict(saved)
    except Exception:
        logger.warning("Correo: no se pudo leer la configuración guardada", exc_info=True)
        return {}


def _put(db: Session, field: str, value: str) -> None:
    row = db.get(AppSetting, _PREFIX + field)
    if row is None:
        db.add(AppSetting(key=_PREFIX + field, value=value))
    else:
        row.value = value


def get() -> dict[str, str]:
    """La configuración vigente (el script de Google y su remitente)."""
    saved = _load()
    return {
        "script_url": saved.get("script_url", ""),
        "script_token": saved.get("script_token", ""),
        "from": saved.get("script_from", ""),
    }


def smtp_ready() -> bool:
    """SMTP configurado en el entorno. En Render solo cuenta si se declara un plan de pago (SMTP_ON_RENDER=1)."""
    blocked = bool(os.getenv("RENDER")) and os.getenv("SMTP_ON_RENDER") != "1"
    return settings.mail_enabled and not blocked


def enabled() -> bool:
    """True si se puede enviar. El script solo se guarda después de una prueba que salió bien."""
    if smtp_ready():
        return True
    cfg = get()
    return bool(cfg["script_url"] and cfg["script_token"])


def script_code(db: Session) -> str:
    """El código para pegar en Google, con una clave propia para que nadie más pueda enviar con él."""
    token = get()["script_token"]
    if not token:
        token = secrets.token_urlsafe(32)
        _put(db, "script_token", token)
        db.commit()
        _forget()
    return SCRIPT_CODE.format(token=token)


def save(db: Session, script_url: str, sender: str) -> None:
    _put(db, "script_url", script_url)
    _put(db, "script_from", sender)
    db.commit()
    _forget()


def clear(db: Session) -> None:
    """Desconecta el correo y borra también la clave (el script viejo deja de servir) y restos de SMTP."""
    for row in db.scalars(select(AppSetting).where(AppSetting.key.startswith(_PREFIX))).all():
        db.delete(row)
    db.commit()
    _forget()
