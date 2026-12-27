"""Prepara PayPal para Keizo: crea el producto, el plan Pro mensual y (si hay URL pública) el webhook.

Uso (desde la carpeta kaizo, con PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET y PAYPAL_MODE en .env):
    .venv\\Scripts\\python scripts\\paypal_setup.py

Guarda PAYPAL_PLAN_ID (y PAYPAL_WEBHOOK_ID) en .env. Se puede correr varias veces: lo que ya
existe en .env no se vuelve a crear. Para pasar de pruebas (sandbox) a cobros reales (live), cambia
las llaves y PAYPAL_MODE=live, borra PAYPAL_PLAN_ID y PAYPAL_WEBHOOK_ID de .env y vuelve a correrlo.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.config import settings  # noqa: E402
from app.services.billing import BillingError  # noqa: E402
from app.services.paypal import PayPalClient  # noqa: E402
from app.services.plans import PRO, price_label  # noqa: E402

ENV_FILE = ROOT / ".env"


def save_to_env(key: str, value: str) -> None:
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []
    lines = [line for line in lines if not line.strip().startswith(f"{key}=")]
    lines.append(f"{key}={value}")
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    if not (settings.paypal_client_id and settings.paypal_client_secret):
        print("Falta PAYPAL_CLIENT_ID o PAYPAL_CLIENT_SECRET en .env")
        return 1
    client = PayPalClient(settings.paypal_client_id, settings.paypal_client_secret, settings.paypal_mode)
    print(f"Conectando con PayPal ({'COBROS REALES' if settings.paypal_mode == 'live' else 'modo de pruebas'})…")
    try:
        if settings.paypal_plan_id:
            print(f"El plan ya existe: {settings.paypal_plan_id}")
        else:
            product = client.create_product(f"{settings.app_name} Pro")
            plan = client.create_plan(str(product["id"]), f"{settings.app_name} Pro mensual", PRO.price_cents)
            save_to_env("PAYPAL_PLAN_ID", str(plan["id"]))
            print(f"Plan creado: {plan['id']} ({price_label(PRO.price_cents)} USD al mes)")

        url = f"{settings.public_url}/api/v1/pagos/paypal"
        if settings.paypal_webhook_id:
            print(f"El webhook ya existe: {settings.paypal_webhook_id}")
        elif url.startswith("https://") and "127.0.0.1" not in url and "localhost" not in url:
            webhook = client.create_webhook(url)
            save_to_env("PAYPAL_WEBHOOK_ID", str(webhook["id"]))
            print(f"Webhook creado: {webhook['id']} → {url}")
        else:
            print("Sin URL pública todavía: el webhook se crea al publicar Keizo (las renovaciones igual se revisan solas).")
    except BillingError as exc:
        print(f"Error: {exc}")
        return 1
    print("Listo. Reinicia Keizo para activar los pagos.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
