"""Configura WhatsApp Business (API oficial de Meta) desde la consola, para servidores o uso avanzado.

Lo normal es hacerlo dentro de Keizo: Centro en vivo → Conectar (la primera vez abre «Conecta Keizo con
WhatsApp», ver app/services/wa_setup.py). Por consola:
    .venv\\Scripts\\python scripts\\whatsapp_setup.py                    guía paso a paso (se puede repetir)
    .venv\\Scripts\\python scripts\\whatsapp_setup.py probar 50255551234   envía el mensaje de prueba de Meta

Guarda WHATSAPP_TOKEN, WHATSAPP_PHONE_NUMBER_ID y WHATSAPP_BUSINESS_ACCOUNT_ID en .env (nunca los muestra),
revisa la conexión y crea las 3 plantillas de mensaje. Keizo los toma solo, sin reiniciarlo.
"""

from __future__ import annotations

import getpass
import os
import sys
import webbrowser
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.config import settings  # noqa: E402  (también carga el .env)
from app.services.wa_setup import META_APPS, template_payload  # noqa: E402

ENV_FILE = ROOT / ".env"
GRAPH = f"https://graph.facebook.com/{settings.whatsapp_api_version}"

GUIDE = """
Así el código de 6 dígitos y las alertas te llegan al WhatsApp, sin QR. Se hace UNA sola vez (unos 10 min):

  1. Entra a developers.facebook.com/apps con tu Facebook y toca «Crear app».
     Caso de uso: «Conectarte con clientes por WhatsApp» (o tipo «Empresa / Business»). Nombre: Keizo.
  2. Dentro de la app abre WhatsApp → «Configuración de la API» (API Setup). Ahí están los 3 datos:
       · «Generar token de acceso»                       → el TOKEN
       · «Identificador del número de teléfono»          → Phone number ID
       · «Identificador de la cuenta de WhatsApp Business» → WhatsApp Business Account ID
  3. En esa misma página, en «Para» (To), agrega TU número de WhatsApp.
     Meta te manda un código a tu WhatsApp para confirmarlo: escríbelo ahí.
  4. Vuelve a esta ventana y pega cada dato cuando te lo pida.
"""

STATUS = {
    "APPROVED": "aprobada ✓",
    "PENDING": "en revisión de Meta (suele tardar minutos)",
    "REJECTED": "RECHAZADA",
    "PAUSED": "en pausa",
    "DISABLED": "desactivada",
}
BAD_TOKEN, BAD_ID, NOT_ALLOWED = 190, 100, 131030


class MetaError(RuntimeError):
    def __init__(self, message: str, code: int | None) -> None:
        super().__init__(message)
        self.code = code


def save_to_env(key: str, value: str) -> None:
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []
    lines = [line for line in lines if not line.strip().startswith(f"{key}=")]
    lines.append(f"{key}={value}")
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.environ[key] = value


def yes(question: str, default: bool = True) -> bool:
    answer = input(f"{question} {'(S/n)' if default else '(s/N)'}: ").strip().lower()
    return default if not answer else answer in {"s", "si", "sí", "y", "yes"}


def prompt(key: str, question: str, secret: bool = False, digits: bool = False) -> str:
    """Pide un dato hasta que llegue bien y lo guarda en .env."""
    while True:
        if secret:
            print(f"{question}\n  (al pegarlo no se ve nada, es normal: pega con clic derecho o Ctrl+V y presiona Enter)")
            value = getpass.getpass("  > ").strip()
        else:
            value = input(f"{question}\n  > ").strip()
        if digits:
            value = "".join(ch for ch in value if ch.isdigit())
        if value and (not digits or len(value) >= 8):
            break
        print("  Eso no parece correcto. Cópialo otra vez de la página de Meta.")
    save_to_env(key, value)
    print(f"  Guardado ✓ ({len(value)} caracteres)" if secret else "  Guardado ✓")
    return value


class Meta:
    def __init__(self, token: str) -> None:
        self.client = httpx.Client(timeout=20.0, headers={"Authorization": f"Bearer {token}"})

    def call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        response = self.client.request(method, f"{GRAPH}/{path}", **kwargs)
        data: dict[str, Any] = response.json() if response.content else {}
        if response.status_code >= 400:
            error = data.get("error") or {}
            code = error.get("code") if isinstance(error.get("code"), int) else None
            message = error.get("error_user_msg") or error.get("message") or f"HTTP {response.status_code}"
            raise MetaError(f"{message} (código {code})", code)
        return data


def connect() -> tuple[Meta, str, str]:
    """Token y número: los pide si faltan o si Meta los rechaza (por ejemplo, un token de 24 h que ya venció)."""
    token = os.getenv("WHATSAPP_TOKEN", "").strip()
    phone_id = os.getenv("WHATSAPP_PHONE_NUMBER_ID", "").strip()
    if token and phone_id and not yes("Ya hay un WhatsApp guardado. ¿Lo dejo así?"):
        token = phone_id = ""
    if not (token and phone_id):
        print(GUIDE)
        if yes("¿Abro la página de Meta en tu navegador?"):
            webbrowser.open(META_APPS)
        input("\nCuando tengas la página de «Configuración de la API» abierta, presiona Enter...")
    for _ in range(5):
        token = token or prompt("WHATSAPP_TOKEN", "\nPega el TOKEN de acceso:", secret=True)
        phone_id = phone_id or prompt("WHATSAPP_PHONE_NUMBER_ID", "\nPega el Identificador del número de teléfono:", digits=True)
        meta = Meta(token)
        try:
            phone = meta.call("GET", phone_id, params={"fields": "display_phone_number,verified_name"})
        except MetaError as exc:
            if exc.code == BAD_TOKEN:
                print("\n✗ Meta no aceptó el token (venció o se copió incompleto). Genera uno nuevo y pégalo.")
                token = ""
                continue
            if exc.code == BAD_ID:
                print("\n✗ Ese Identificador del número no es correcto. Cópialo otra vez.")
                phone_id = ""
                continue
            raise
        print(f"\nConectado ✓  Keizo enviará desde: {phone.get('display_phone_number')} · {phone.get('verified_name')}")
        return meta, token, phone_id
    raise SystemExit("\nNo se pudo conectar. Revisa los datos en la página de Meta y vuelve a correr este script.")


def create_templates(meta: Meta) -> bool:
    """Crea las 3 plantillas que faltan. True si la del código ya está aprobada."""
    waba_id = os.getenv("WHATSAPP_BUSINESS_ACCOUNT_ID", "").strip()
    for _ in range(3):
        waba_id = waba_id or prompt(
            "WHATSAPP_BUSINESS_ACCOUNT_ID", "\nPega el Identificador de la cuenta de WhatsApp Business:", digits=True
        )
        try:
            listed = meta.call(
                "GET", f"{waba_id}/message_templates", params={"fields": "name,language,status,rejected_reason", "limit": 200}
            )
            break
        except MetaError as exc:
            if exc.code != BAD_ID:
                raise
            print("\n✗ Ese Identificador de la cuenta no es correcto. Cópialo otra vez.")
            waba_id = ""
    else:
        raise SystemExit("\nNo se pudo abrir la cuenta de WhatsApp Business. Revisa el identificador en Meta.")
    existing = {(t.get("name"), t.get("language")): t for t in listed.get("data", [])}
    code_ready = False
    print("\nMensajes de Keizo (Meta los revisa una vez):")
    for kind in ("code", "attack", "clear"):
        payload = template_payload(kind)
        found = existing.get((payload["name"], payload["language"]))
        label = {"code": "Código de 6 dígitos", "attack": "Ataque en curso", "clear": "Amenaza neutralizada"}[kind]
        if found is None:
            created = meta.call("POST", f"{waba_id}/message_templates", json=payload)
            found = {"status": created.get("status", "PENDING")}
        status = str(found.get("status", ""))
        reason = f" ({found.get('rejected_reason')})" if status == "REJECTED" and found.get("rejected_reason") else ""
        print(f"  · {label}: {STATUS.get(status, status.lower())}{reason}")
        code_ready = code_ready or (kind == "code" and status == "APPROVED")
    return code_ready


def send_hello(meta: Meta, phone_id: str, number: str) -> bool:
    to = "".join(ch for ch in number if ch.isdigit())
    template = {"name": "hello_world", "language": {"code": "en_US"}}
    try:
        meta.call(
            "POST",
            f"{phone_id}/messages",
            json={"messaging_product": "whatsapp", "to": to, "type": "template", "template": template},
        )
    except MetaError as exc:
        if exc.code == NOT_ALLOWED:
            print(f"✗ Meta aún no deja enviar a +{to}: agrégalo en «Configuración de la API» → «Para» y confírmalo.")
        else:
            print(f"✗ No se pudo enviar: {exc}")
        return False
    print(f"Enviado ✓  Revisa el WhatsApp de +{to}: llegó el mensaje de prueba de Meta («Hello World»).")
    return True


def setup() -> int:
    print("=" * 64 + "\n  Configurar WhatsApp para Keizo (API oficial, sin QR)\n" + "=" * 64)
    try:
        meta, _, phone_id = connect()
        code_ready = create_templates(meta)
        number = input("\nTu número de WhatsApp con código de país, para mandarte una prueba (ej. 50233376793)\n  > ")
        if number.strip():
            send_hello(meta, phone_id, number)
    except (MetaError, httpx.HTTPError) as exc:
        print(f"\nError: {exc}")
        return 1

    print("\n¡Listo! Keizo ya puede enviar por WhatsApp (no hace falta reiniciarlo).")
    print("Ve al Centro en vivo, escribe tu número, toca Conectar y pon el código que te llega.")
    if not code_ready:
        print(
            "\nMientras Meta aprueba el mensaje del código: escribe «hola» desde tu WhatsApp al número que envía.\n"
            "Durante 24 h Keizo te puede mandar el código y las alertas como mensaje normal."
        )
    print(
        "\nOjo: el token de «Generar token de acceso» dura 24 horas. Para uno que no vence: business.facebook.com →\n"
        "Configuración del negocio → Usuarios del sistema → Agregar (Admin) → asígnale tu app → Generar token\n"
        "(permisos whatsapp_business_messaging y whatsapp_business_management). Luego abre esto otra vez y pégalo."
    )
    return 0


def send_test(number: str) -> int:
    if not (settings.whatsapp_token and settings.whatsapp_phone_number_id):
        print("Primero corre este script sin argumentos para guardar el token y el número.")
        return 1
    return 0 if send_hello(Meta(settings.whatsapp_token), settings.whatsapp_phone_number_id, number) else 1


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] == "probar":
        return send_test(argv[1])
    if argv:
        print(__doc__)
        return 1
    return setup()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
