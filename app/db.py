"""Conexión a la base de datos: SQLite en local; MySQL/TiDB o Postgres en producción."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import certifi
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import settings


def utcnow() -> datetime:
    """Hora actual en UTC sin zona horaria (se guarda igual en todas las bases)."""
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


def _engine_options(url: str) -> dict[str, Any]:
    parsed = make_url(url)
    backend = parsed.get_backend_name()
    if backend == "sqlite":
        return {"connect_args": {"check_same_thread": False}}
    options: dict[str, Any] = {"pool_pre_ping": True, "pool_recycle": 280}
    if backend == "postgresql":
        # Neon y otros poolers (PgBouncer en modo transacción) no mantienen prepared statements
        # con nombre entre transacciones; psycopg los desactiva con prepare_threshold=None.
        options["connect_args"] = {"prepare_threshold": None}
    if backend == "mysql":
        options["connect_args"] = {"charset": "utf8mb4"}
        # Las bases en la nube (TiDB, Aiven...) exigen conexión cifrada y verificada.
        if parsed.host not in (None, "localhost", "127.0.0.1"):
            options["connect_args"]["ssl"] = {"ca": certifi.where()}
    return options


engine = create_engine(settings.database_url, **_engine_options(settings.database_url))
SessionLocal = sessionmaker(engine, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """Dependencia de FastAPI: una sesión por petición, siempre cerrada al final."""
    with SessionLocal() as session:
        yield session


def init_db() -> None:
    from . import models  # noqa: F401  (registra las tablas)

    Base.metadata.create_all(engine)
    _add_missing_columns()


def _add_missing_columns() -> None:
    """Migración aditiva: agrega columnas nuevas (opcionales) a tablas existentes sin tocar los datos."""
    inspector = inspect(engine)
    with engine.begin() as connection:
        for table in Base.metadata.sorted_tables:
            if not inspector.has_table(table.name):
                continue
            existing = {column["name"] for column in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in existing or not column.nullable:
                    continue
                column_type = column.type.compile(dialect=engine.dialect)
                connection.execute(text(f"ALTER TABLE {table.name} ADD COLUMN {column.name} {column_type}"))
