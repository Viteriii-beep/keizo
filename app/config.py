"""Configuración de la plataforma, leída una sola vez desde el entorno (o un archivo .env)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT_DIR / ".env"
# Lo que ya venía del entorno antes de leer el .env (Render, las pruebas): nunca se reemplaza.
_FROM_OUTSIDE = frozenset(os.environ)


def _read_dotenv(path: Path) -> dict[str, str]:
    """Un .env sencillo (CLAVE=valor)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _load_dotenv(path: Path) -> None:
    """Carga el .env. Las variables ya definidas tienen prioridad."""
    for key, value in _read_dotenv(path).items():
        os.environ.setdefault(key, value)


def _flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "si", "sí", "on"}


_DRIVERS = {
    # Los proveedores entregan URLs sin driver; SQLAlchemy necesita saber cuál usar.
    "postgres://": "postgresql+psycopg://",
    "postgresql://": "postgresql+psycopg://",
    "mysql://": "mysql+pymysql://",  # MySQL y TiDB (compatibles con MySQL Workbench)
}


def _database_url() -> str:
    url = os.getenv("DATABASE_URL") or f"sqlite:///{(ROOT_DIR / 'kaizo.db').as_posix()}"
    for prefix, replacement in _DRIVERS.items():
        if url.startswith(prefix):
            return replacement + url[len(prefix) :]
    return url


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str
    public_url: str
    admin_user: str
    admin_password: str | None
    database_url: str
    allow_private_targets: bool
    trust_proxy: bool
    secure_cookies: bool
    session_days: int
    log_level: str
    # Vigilancia 24/7 de las webs conectadas (y la revisión al conectarlas). Las pruebas la apagan.
    monitor_enabled: bool
    # Pagos con Recurrente (Guatemala). Sin la llave secreta, los pagos quedan desactivados.
    recurrente_secret_key: str | None
    recurrente_webhook_secret: str | None
    recurrente_price_id: str | None
    # Pagos con PayPal (tienen prioridad si están configurados). Ver scripts/paypal_setup.py.
    paypal_client_id: str | None
    paypal_client_secret: str | None
    paypal_mode: str  # "sandbox" para probar, "live" para cobrar de verdad
    paypal_plan_id: str | None
    paypal_webhook_id: str | None
    pro_price_cents: int
    # Alertas por WhatsApp (API oficial de WhatsApp de Meta). Sin token funcionan en "modo prueba":
    # cada mensaje se escribe en la ventana del servidor en vez de enviarse. Ver README → "Alertas por WhatsApp".
    whatsapp_token: str | None
    whatsapp_phone_number_id: str | None
    whatsapp_api_version: str
    whatsapp_lang: str
    whatsapp_template_code: str
    whatsapp_template_attack: str
    whatsapp_template_clear: str
    whatsapp_daily_limit: int  # avisos de ataques por persona al día (cuidan tu saldo de WhatsApp)
    # WhatsApp vinculado por QR desde /admin (services/wa_link.py). Las pruebas lo apagan.
    whatsapp_link_enabled: bool
    # SMS desde tu propio celular Android con la app gratuita SMS Gateway (services/sms.py). Vacío = la nube.
    sms_gateway_user: str | None
    sms_gateway_password: str | None
    sms_gateway_url: str | None
    # Alertas por correo (services/mailer.py + services/email_alerts.py). Con Gmail: SMTP_HOST=smtp.gmail.com,
    # SMTP_PORT=465, SMTP_USER=tu correo, SMTP_PASS=la contraseña de aplicación de 16 letras, MAIL_FROM=tu correo.
    smtp_host: str | None
    smtp_port: int
    smtp_user: str | None
    smtp_password: str | None
    mail_from: str | None
    mail_from_name: str

    @property
    def whatsapp_live(self) -> bool:
        """True si los mensajes de WhatsApp se envían de verdad (no en modo prueba)."""
        return bool(self.whatsapp_token and self.whatsapp_phone_number_id)

    @property
    def mail_enabled(self) -> bool:
        """True si Keizo puede enviar correos de verdad (hay servidor SMTP y remitente configurados)."""
        return bool(self.smtp_host and self.smtp_user and self.smtp_password and (self.mail_from or self.smtp_user))

    @property
    def payment_provider(self) -> str | None:
        """Pasarela activa: PayPal si está configurado; si no, Recurrente; si no, ninguna."""
        if self.paypal_client_id and self.paypal_client_secret and self.paypal_plan_id:
            return "paypal"
        if self.recurrente_secret_key:
            return "recurrente"
        return None

    @property
    def payment_provider_name(self) -> str:
        return {"paypal": "PayPal", "recurrente": "Recurrente"}.get(self.payment_provider or "", "nuestra pasarela de pago")

    @property
    def payments_enabled(self) -> bool:
        return self.payment_provider is not None

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            app_name=os.getenv("APP_NAME", "Keizo"),
            public_url=os.getenv("PUBLIC_URL", "http://127.0.0.1:8000").rstrip("/"),
            admin_user=os.getenv("ADMIN_USER", "admin"),
            admin_password=os.getenv("ADMIN_PASSWORD") or None,
            database_url=_database_url(),
            allow_private_targets=_flag("ALLOW_PRIVATE_TARGETS"),
            trust_proxy=_flag("TRUST_PROXY"),
            secure_cookies=_flag("SECURE_COOKIES"),
            session_days=int(os.getenv("SESSION_DAYS", "30")),
            log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
            monitor_enabled=_flag("MONITOR_ENABLED", default=True),
            recurrente_secret_key=os.getenv("RECURRENTE_SECRET_KEY") or None,
            recurrente_webhook_secret=os.getenv("RECURRENTE_WEBHOOK_SECRET") or None,
            recurrente_price_id=os.getenv("RECURRENTE_PRICE_ID") or None,
            paypal_client_id=os.getenv("PAYPAL_CLIENT_ID") or None,
            paypal_client_secret=os.getenv("PAYPAL_CLIENT_SECRET") or None,
            paypal_mode="live" if os.getenv("PAYPAL_MODE", "sandbox").strip().lower() == "live" else "sandbox",
            paypal_plan_id=os.getenv("PAYPAL_PLAN_ID") or None,
            paypal_webhook_id=os.getenv("PAYPAL_WEBHOOK_ID") or None,
            pro_price_cents=int(os.getenv("PRO_PRICE_CENTS", "500")),
            whatsapp_token=os.getenv("WHATSAPP_TOKEN") or None,
            whatsapp_phone_number_id=os.getenv("WHATSAPP_PHONE_NUMBER_ID") or None,
            whatsapp_api_version=os.getenv("WHATSAPP_API_VERSION", "v23.0"),
            whatsapp_lang=os.getenv("WHATSAPP_LANG", "es"),
            whatsapp_template_code=os.getenv("WHATSAPP_TEMPLATE_CODE", "kaizo_codigo"),
            whatsapp_template_attack=os.getenv("WHATSAPP_TEMPLATE_ATTACK", "kaizo_ataque_en_curso"),
            whatsapp_template_clear=os.getenv("WHATSAPP_TEMPLATE_CLEAR", "kaizo_amenaza_neutralizada"),
            whatsapp_daily_limit=int(os.getenv("WHATSAPP_DAILY_LIMIT", "20")),
            whatsapp_link_enabled=_flag("WHATSAPP_LINK", default=True),
            sms_gateway_user=os.getenv("SMS_GATEWAY_USER") or None,
            sms_gateway_password=os.getenv("SMS_GATEWAY_PASSWORD") or None,
            sms_gateway_url=os.getenv("SMS_GATEWAY_URL") or None,
            smtp_host=os.getenv("SMTP_HOST") or None,
            smtp_port=int(os.getenv("SMTP_PORT", "465")),
            smtp_user=os.getenv("SMTP_USER") or None,
            smtp_password=os.getenv("SMTP_PASSWORD") or os.getenv("SMTP_PASS") or None,
            mail_from=os.getenv("MAIL_FROM") or None,
            mail_from_name=os.getenv("MAIL_FROM_NAME", "Keizo"),
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    _load_dotenv(ENV_FILE)
    return Settings.from_env()


settings = get_settings()

# Lo que se conecta desde Keizo con Keizo encendido (WhatsApp de Meta o SMS desde tu celular).
_WHATSAPP_KEYS = {
    "WHATSAPP_TOKEN": "whatsapp_token",
    "WHATSAPP_PHONE_NUMBER_ID": "whatsapp_phone_number_id",
    "SMS_GATEWAY_USER": "sms_gateway_user",
    "SMS_GATEWAY_PASSWORD": "sms_gateway_password",
    "SMS_GATEWAY_URL": "sms_gateway_url",
}


def save_env(values: dict[str, str]) -> None:
    """Guarda (o reemplaza) estas claves en .env sin tocar las demás."""
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.is_file() else []
    lines = [line for line in lines if line.split("=", 1)[0].strip() not in values]
    lines += [f"{key}={value}" for key, value in values.items()]
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _env_mtime() -> float:
    try:
        return ENV_FILE.stat().st_mtime
    except OSError:
        return 0.0


_env_seen = [_env_mtime()]


def refresh_whatsapp() -> None:
    """La página para conectar el envío guarda sus datos en el .env con Keizo encendido: aquí se toman sin
    reiniciar (también un token nuevo cuando el anterior vence). Solo lo que viene del .env."""
    mtime = _env_mtime()
    if mtime == _env_seen[0]:
        return
    _env_seen[0] = mtime
    values = _read_dotenv(ENV_FILE)
    for key, field in _WHATSAPP_KEYS.items():
        if key not in _FROM_OUTSIDE:
            object.__setattr__(settings, field, values.get(key) or None)  # única excepción a "solo lectura"
