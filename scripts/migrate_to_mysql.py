"""Copia todos los datos de la base local SQLite a MySQL, sin borrar nada.

Uso (desde la carpeta del proyecto):
    .venv\\Scripts\\python scripts\\migrate_to_mysql.py "mysql://kaizo_app:CLAVE@127.0.0.1:3306/kaizo"

- Crea las tablas en MySQL si no existen.
- Copia tabla por tabla, respetando las relaciones (primero usuarios, después sitios, etc.).
- Si una tabla de MySQL ya tiene datos, la salta (se puede ejecutar más de una vez sin duplicar).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not argv[1].startswith("mysql://"):
        print(__doc__)
        return 2

    from sqlalchemy import MetaData, create_engine, func, select

    from app import models  # noqa: F401  (registra las tablas)
    from app.config import _DRIVERS
    from app.db import Base, _engine_options

    source_url = f"sqlite:///{(ROOT / 'kaizo.db').as_posix()}"
    target_url = _DRIVERS["mysql://"] + argv[1][len("mysql://") :]
    source = create_engine(source_url)
    target = create_engine(target_url, **_engine_options(target_url))

    Base.metadata.create_all(target)
    reflected = MetaData()
    reflected.reflect(bind=source)

    with source.connect() as src, target.begin() as dst:
        for table in Base.metadata.sorted_tables:
            if table.name not in reflected.tables:
                print(f"  {table.name:<16} no existe en la base local, se omite")
                continue
            if dst.execute(select(func.count()).select_from(table)).scalar_one():
                print(f"  {table.name:<16} ya tiene datos en MySQL, se omite")
                continue
            source_table = reflected.tables[table.name]
            shared = [c.name for c in source_table.columns if c.name in table.columns]
            rows = [dict(row) for row in src.execute(select(*[source_table.c[name] for name in shared])).mappings()]
            if rows:
                dst.execute(table.insert(), rows)
            print(f"  {table.name:<16} {len(rows)} filas copiadas")
    print("Listo: tus datos ya están en MySQL.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
