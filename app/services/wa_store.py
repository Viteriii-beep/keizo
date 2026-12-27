"""Respaldo de la sesión de WhatsApp vinculado en la base de datos (la permanente: Neon/Postgres, MySQL o SQLite).

El disco de Render (plan gratis) se borra en cada redespliegue y cuando el servicio duerme: el archivo de la
sesión de WhatsApp (whatsapp-kaizo.sqlite3) desaparecería y habría que volver a escanear el QR. Para evitarlo
se guarda una copia consistente de ese archivo dentro de la base (que sí es permanente) y se restaura al
arrancar, de modo que Keizo se reconecta solo sin volver a vincular.

Todo es defensivo: si la base falla, ninguna de estas funciones puede tumbar la app ni cortar el envío por
WhatsApp. Solo registran el problema y siguen.
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

from sqlalchemy import text

logger = logging.getLogger("kaizo.whatsapp.store")

_TABLE = "kz_wa_session"
_SLOT = "linked"  # una sola sesión vinculada


def _engine() -> object:
    from ..db import engine  # importación tardía: no toca la base al cargar el módulo

    return engine


def _dialect() -> str:
    return _engine().dialect.name  # type: ignore[attr-defined]


def _ensure_table() -> None:
    dialect = _dialect()
    if dialect == "postgresql":
        ddl = f"CREATE TABLE IF NOT EXISTS {_TABLE} (slot TEXT PRIMARY KEY, data BYTEA NOT NULL, updated_at TIMESTAMP NOT NULL)"
    elif dialect == "mysql":
        ddl = f"CREATE TABLE IF NOT EXISTS {_TABLE} (slot VARCHAR(32) PRIMARY KEY, data LONGBLOB NOT NULL, updated_at DATETIME NOT NULL)"
    else:  # sqlite
        ddl = f"CREATE TABLE IF NOT EXISTS {_TABLE} (slot TEXT PRIMARY KEY, data BLOB NOT NULL, updated_at TIMESTAMP NOT NULL)"
    with _engine().begin() as conn:  # type: ignore[attr-defined]
        conn.execute(text(ddl))


def _snapshot(path: Path) -> bytes | None:
    """Imagen consistente del sqlite de la sesión (incluye lo que esté sin volcar en el WAL), como bytes."""
    try:
        source = sqlite3.connect(str(path), timeout=10)
        try:
            return source.serialize()  # Python 3.11+: imagen completa y válida del archivo de base
        finally:
            source.close()
    except Exception:
        logger.exception("No se pudo leer la sesión de WhatsApp para respaldarla")
        return None


def _restore_file(path: Path, blob: bytes) -> bool:
    """Escribe la imagen guardada como el archivo de la sesión (y borra restos del WAL anterior)."""
    try:
        for suffix in ("-wal", "-shm", "-journal"):
            extra = Path(f"{path}{suffix}")
            if extra.exists():
                extra.unlink()
        path.write_bytes(blob)
        return True
    except Exception:
        logger.exception("No se pudo restaurar la sesión de WhatsApp en el disco")
        return False


def save(path: Path) -> bool:
    """Guarda en la base una copia de la sesión actual. Devuelve True si quedó guardada."""
    if not path.exists():
        return False
    blob = _snapshot(path)
    if not blob:
        return False
    try:
        from ..db import utcnow

        _ensure_table()
        dialect = _dialect()
        if dialect == "postgresql":
            sql = f"INSERT INTO {_TABLE} (slot, data, updated_at) VALUES (:s, :d, :t) ON CONFLICT (slot) DO UPDATE SET data = EXCLUDED.data, updated_at = EXCLUDED.updated_at"
        elif dialect == "mysql":
            sql = f"INSERT INTO {_TABLE} (slot, data, updated_at) VALUES (:s, :d, :t) ON DUPLICATE KEY UPDATE data = VALUES(data), updated_at = VALUES(updated_at)"
        else:  # sqlite
            sql = f"INSERT INTO {_TABLE} (slot, data, updated_at) VALUES (:s, :d, :t) ON CONFLICT(slot) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at"
        with _engine().begin() as conn:  # type: ignore[attr-defined]
            conn.execute(text(sql), {"s": _SLOT, "d": blob, "t": utcnow()})
        return True
    except Exception:
        logger.exception("No se pudo guardar la sesión de WhatsApp en la base")
        return False


def load(path: Path) -> bool:
    """Restaura la sesión desde la base al disco si no hay una local. La local siempre manda."""
    if path.exists():
        return True
    try:
        _ensure_table()
        with _engine().connect() as conn:  # type: ignore[attr-defined]
            row = conn.execute(text(f"SELECT data FROM {_TABLE} WHERE slot = :s"), {"s": _SLOT}).first()
    except Exception:
        logger.exception("No se pudo leer la sesión de WhatsApp de la base")
        return False
    if not row or not row[0]:
        return False
    blob = row[0]
    if isinstance(blob, memoryview):
        blob = blob.tobytes()
    return _restore_file(path, bytes(blob))


def delete() -> None:
    """Borra la copia guardada en la base (al desvincular)."""
    try:
        _ensure_table()
        with _engine().begin() as conn:  # type: ignore[attr-defined]
            conn.execute(text(f"DELETE FROM {_TABLE} WHERE slot = :s"), {"s": _SLOT})
    except Exception:
        logger.exception("No se pudo borrar la sesión de WhatsApp de la base")
