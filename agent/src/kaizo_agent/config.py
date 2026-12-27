"""Configuración del agente: valores seguros por defecto y lectura desde variables de entorno."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, fields
from typing import Any, Literal

Mode = Literal["block", "monitor"]

DEFAULT_LOGIN_PATHS: tuple[str, ...] = (
    "/login",
    "/signin",
    "/sign-in",
    "/wp-login.php",
    "/admin/login",
    "/user/login",
    "/auth/login",
    "/api/login",
    "/api/auth/login",
    "/account/login",
    "/accounts/login",
    "/entrar",
    "/iniciar-sesion",
)
DEFAULT_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
# Rutas típicas de chatbots y asistentes con IA: allí la inyección de prompt se bloquea al primer intento.
DEFAULT_AI_PATHS: tuple[str, ...] = (
    "/chat",
    "/api/chat",
    "/ai",
    "/api/ai",
    "/assistant",
    "/api/assistant",
    "/bot",
    "/api/bot",
    "/llm",
    "/api/llm",
    "/gpt",
    "/api/gpt",
    "/ask",
    "/api/ask",
    "/copilot",
    "/api/copilot",
    "/completions",
    "/api/completions",
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/messages",
)


@dataclass(frozen=True, slots=True)
class AgentConfig:
    """Todas las opciones del agente. Inmutable: créala una vez al iniciar la app."""

    # "block" bloquea los ataques; "monitor" solo los registra (ideal para los primeros días).
    mode: Mode = "block"
    # Puntaje de riesgo a partir del cual una petición se bloquea (5 = una señal crítica).
    block_threshold: int = 5

    # Límites de inspección y de protocolo.
    max_body_bytes: int = 64 * 1024
    max_url_length: int = 4096
    max_params: int = 256
    allowed_methods: frozenset[str] = DEFAULT_METHODS

    # Exceso de peticiones por IP.
    rate_limit_requests: int = 600
    rate_limit_window: float = 60.0

    # Fuerza bruta: intentos de inicio de sesión (POST) por IP.
    login_paths: tuple[str, ...] = DEFAULT_LOGIN_PATHS
    login_max_attempts: int = 10
    login_window: float = 300.0

    # Bloqueo temporal de IPs que atacan repetidamente. Cada reincidencia multiplica
    # el tiempo por 4 (15 min → 1 h → 4 h) hasta ban_max_seconds.
    ban_after_blocks: int = 3
    block_window: float = 300.0
    ban_seconds: float = 900.0
    ban_max_seconds: float = 86_400.0

    # Escudo anti-IA. Una IA atacante prueba variantes hasta encontrar la que pasa: tras
    # su primer ataque, la IP queda "en sospecha" y sus siguientes intentos se bloquean
    # con menos evidencia (suspect_threshold en vez de block_threshold).
    suspect_seconds: float = 900.0
    suspect_threshold: int = 3
    # Rutas de tu web que usan IA (chatbots, asistentes); se comparan por prefijo.
    ai_paths: tuple[str, ...] = DEFAULT_AI_PATHS
    # Bloquear los robots que copian tu contenido para entrenar IA (GPTBot, CCBot, Bytespider...).
    block_ai_crawlers: bool = False
    # Bloquear las IPs que atacaron otras webs de la red Keizo (requiere conexión con el panel).
    shared_blocklist: bool = True

    # Red: proxies de confianza (CIDR) para leer la IP real del visitante.
    trusted_proxies: tuple[str, ...] = ()
    client_ip_header: str = "x-forwarded-for"
    allow_ips: tuple[str, ...] = ()
    skip_paths: tuple[str, ...] = ()
    disabled_rules: frozenset[str] = frozenset()

    # Agrega cabeceras de seguridad básicas a las respuestas si faltan.
    security_headers: bool = True

    # Conexión con el panel de Keizo (opcional).
    api_key: str | None = None
    endpoint: str | None = None
    report_interval: float = 5.0

    def __post_init__(self) -> None:
        if self.mode not in ("block", "monitor"):
            raise ValueError("mode debe ser 'block' o 'monitor'")
        for name in (
            "block_threshold",
            "max_body_bytes",
            "max_url_length",
            "max_params",
            "rate_limit_requests",
            "suspect_threshold",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} debe ser mayor que 0")
        if self.suspect_seconds < 0 or self.ban_seconds <= 0 or self.ban_max_seconds < self.ban_seconds:
            raise ValueError("Tiempos inválidos: suspect_seconds >= 0 y ban_max_seconds >= ban_seconds > 0")
        if self.endpoint and not self.endpoint.startswith(("https://", "http://")):
            raise ValueError("endpoint debe empezar con https://")
        if bool(self.api_key) != bool(self.endpoint):
            raise ValueError("Para conectar con el panel necesitas api_key y endpoint juntos")
        # Normaliza secuencias recibidas como listas.
        for name in ("login_paths", "trusted_proxies", "allow_ips", "skip_paths", "ai_paths"):
            value = getattr(self, name)
            if not isinstance(value, tuple):
                object.__setattr__(self, name, tuple(value))
        for name in ("allowed_methods", "disabled_rules"):
            value = getattr(self, name)
            if not isinstance(value, frozenset):
                object.__setattr__(self, name, frozenset(value))
        object.__setattr__(self, "allowed_methods", frozenset(m.upper() for m in self.allowed_methods))

    @property
    def reporting_enabled(self) -> bool:
        return bool(self.api_key and self.endpoint)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, **overrides: Any) -> AgentConfig:
        """Lee KAIZO_* del entorno; los argumentos explícitos tienen prioridad."""
        env = os.environ if environ is None else environ
        values: dict[str, Any] = {}
        for key, (field_name, parse) in _ENV_FIELDS.items():
            raw = env.get(key)
            if raw not in (None, ""):
                values[field_name] = parse(raw)
        valid = {f.name for f in fields(cls)}
        unknown = set(overrides) - valid
        if unknown:
            raise TypeError(f"Opciones desconocidas: {', '.join(sorted(unknown))}")
        values.update({k: v for k, v in overrides.items() if v is not None})
        return cls(**values)


def _csv(raw: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _bool(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes", "si", "sí", "on"}


def _frozen(raw: str) -> frozenset[str]:
    return frozenset(_csv(raw))


_ENV_FIELDS: dict[str, tuple[str, Any]] = {
    "KAIZO_MODE": ("mode", str.strip),
    "KAIZO_API_KEY": ("api_key", str.strip),
    "KAIZO_ENDPOINT": ("endpoint", str.strip),
    "KAIZO_BLOCK_THRESHOLD": ("block_threshold", int),
    "KAIZO_RATE_LIMIT": ("rate_limit_requests", int),
    "KAIZO_RATE_WINDOW": ("rate_limit_window", float),
    "KAIZO_LOGIN_MAX_ATTEMPTS": ("login_max_attempts", int),
    "KAIZO_BAN_SECONDS": ("ban_seconds", float),
    "KAIZO_BAN_MAX_SECONDS": ("ban_max_seconds", float),
    "KAIZO_SUSPECT_SECONDS": ("suspect_seconds", float),
    "KAIZO_AI_PATHS": ("ai_paths", _csv),
    "KAIZO_BLOCK_AI_CRAWLERS": ("block_ai_crawlers", _bool),
    "KAIZO_SHARED_BLOCKLIST": ("shared_blocklist", _bool),
    "KAIZO_TRUSTED_PROXIES": ("trusted_proxies", _csv),
    "KAIZO_ALLOW_IPS": ("allow_ips", _csv),
    "KAIZO_SKIP_PATHS": ("skip_paths", _csv),
    "KAIZO_DISABLED_RULES": ("disabled_rules", _frozen),
    "KAIZO_SECURITY_HEADERS": ("security_headers", _bool),
}
