"""Configuración del correo SMTP de Keizo, tomada de las variables de entorno o, si no, de la base de datos.

En producción (Render con repositorio público) la contraseña de aplicación no puede ir en el código ni es
cómodo ponerla en variables de entorno, así que el dueño la pega una sola vez en su panel de /admin y se
guarda en la tabla app_settings (Neon). Así sobrevive a los reinicios. Las variables de entorno tienen
prioridad: si SMTP_* está definido en el entorno, se usa eso y la base se ignora.
"""

from __future__ import annotations

import logging

from ..config import settings

logger = logging.getLogger("kaizo.mail_config")

# Claves en app_settings (con prefijo para no chocar con otros ajustes futuros).
_PREFIX = "mail."
FIELDS = ("smtp_host", "smtp_port", "smtp_user", "smtp_password", "mail_from", "mail_from_name")

_cache: dict[str, str] | None = None


def _load_db() -> dict[str, str]:
    """Lee los ajustes de correo guardados en la base. Nunca lanza: si falla, devuelve vacío."""
    from ..db import SessionLocal
    from ..models import AppSetting

    out: dict[str, str] = {}
    try:
        with SessionLocal() as db:
            keys = [_PREFIX + f for f in FIELDS]
            for row in db.query(AppSetting).filter(AppSetting.key.in_(keys)).all():
                out[row.key[len(_PREFIX):]] = row.value or ""
    except Exception:  # la tabla puede no existir aún, o la base no estar lista
        logger.debug("mail_config: no se pudo leer la configuración de la base", exc_info=True)
    return out


def get() -> dict[str, object]:
    """La configuración de correo vigente. El entorno manda; si no hay, se usa lo guardado en la base."""
    global _cache
    if _cache is not None:
        src = _cache
    elif settings.smtp_host and settings.smtp_user and settings.smtp_password:
        src = {}  # entorno completo: no hace falta la base
    else:
        src = _load_db()
        if src.get("smtp_password"):  # solo cacheamos una configuración completa (nunca el "sin configurar")
            _cache = src
    host = settings.smtp_host or src.get("smtp_host") or ""
    user = settings.smtp_user or src.get("smtp_user") or ""
    password = settings.smtp_password or src.get("smtp_password") or ""
    mail_from = settings.mail_from or src.get("mail_from") or ""
    from_name = settings.mail_from_name or src.get("mail_from_name") or "Keizo"
    if settings.smtp_host:  # el entorno define el puerto
        port = settings.smtp_port
    else:
        raw = src.get("smtp_port") or "465"
        port = int(raw) if str(raw).isdigit() else 465
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "from": mail_from or user,
        "from_name": from_name,
    }


def enabled() -> bool:
    """True si hay servidor, usuario, contraseña y remitente: se puede enviar de verdad."""
    cfg = get()
    return bool(cfg["host"] and cfg["user"] and cfg["password"] and cfg["from"])


def source() -> str:
    """De dónde sale la configuración: 'entorno', 'base' o 'ninguna' (para mostrar en /admin)."""
    if settings.smtp_host and settings.smtp_user and settings.smtp_password:
        return "entorno"
    return "base" if enabled() else "ninguna"


def reload() -> None:
    """Olvida la caché para volver a leer la base en el próximo envío."""
    global _cache
    _cache = None


def save(db, host: str, port: int, user: str, password: str, mail_from: str, from_name: str) -> None:
    """Guarda la configuración de correo en la base (la pega el dueño en /admin). Deja la contraseña anterior
    si se envía vacía (para no borrarla al editar los demás campos)."""
    from ..models import AppSetting

    values = {
        "smtp_host": host.strip(),
        "smtp_port": str(port),
        "smtp_user": user.strip(),
        "mail_from": (mail_from or user).strip(),
        "mail_from_name": (from_name or "Keizo").strip(),
    }
    if password.strip():  # solo se cambia si escribieron una nueva
        values["smtp_password"] = password.strip()
    for field, value in values.items():
        key = _PREFIX + field
        row = db.get(AppSetting, key)
        if row is None:
            db.add(AppSetting(key=key, value=value))
        else:
            row.value = value
    db.commit()
    reload()


def clear(db) -> None:
    """Borra la configuración de correo guardada en la base."""
    from ..models import AppSetting

    for field in FIELDS:
        row = db.get(AppSetting, _PREFIX + field)
        if row is not None:
            db.delete(row)
    db.commit()
    reload()
