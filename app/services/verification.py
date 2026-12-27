"""Verificación de que un dominio le pertenece a quien lo pide.

Cuatro formas, todas comprobadas a la vez (el cliente usa la que le resulte más fácil):
- Código corto en la descripción o el título de la página de inicio: sin tocar código, es un campo
  de texto normal en Shopify, Wix, WordPress… Solo se busca en el <head> (título y metadescripciones),
  que solo edita el dueño: un comentario o una reseña de un visitante nunca cuenta.
- Etiqueta <meta> (para programadores).
- Registro DNS TXT (sirve para cualquier web).
- Archivo de texto en la web.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterator

import dns.exception
import dns.resolver

from ..scanner.net import SafeFetcher

TOKEN_PREFIX = "kaizo-verify="  # noqa: S105 - prefijo público, no es un secreto
DNS_LABEL = "_kaizo"
META_NAME = "kaizo-verify"
WELL_KNOWN_PATH = "/.well-known/kaizo-verify.txt"
FILE_PATHS = (WELL_KNOWN_PATH, "/kaizo-verify.txt")  # algunos hostings no permiten carpetas que empiezan con punto
PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8")
CODE_PREFIX = "kaizo-"
NOT_FOUND_MESSAGE = (
    "Todavía no vemos el código en tu web. Revisa que lo pegaste completo en la descripción y que guardaste "
    "los cambios. Seguimos comprobando automáticamente."
)

_HEAD_TEXT_RE = re.compile(
    r"<title[^>]*>([^<]{0,500})</title>"
    r"|<meta\b[^>]{0,300}?\b(?:name|property)\s*=\s*[\"'](?:description|og:description|og:title|twitter:description"
    r"|twitter:title)[\"'][^>]{0,300}?\bcontent\s*=\s*[\"']([^\"']{0,1000})[\"']"
    r"|<meta\b[^>]{0,300}?\bcontent\s*=\s*[\"']([^\"']{0,1000})[\"'][^>]{0,300}?\b(?:name|property)\s*=\s*[\"']"
    r"(?:description|og:description|og:title|twitter:description|twitter:title)[\"']",
    re.IGNORECASE,
)
_HEAD_END_RE = re.compile(r"</head\s*>|<body\b", re.IGNORECASE)
_META_RE = re.compile(
    r"<meta\b[^>]{0,300}?\bname\s*=\s*[\"']kaizo-verify[\"'][^>]{0,300}?\bcontent\s*=\s*[\"']([^\"']{1,200})[\"']"
    r"|<meta\b[^>]{0,300}?\bcontent\s*=\s*[\"']([^\"']{1,200})[\"'][^>]{0,300}?\bname\s*=\s*[\"']kaizo-verify[\"']",
    re.IGNORECASE,
)


def new_token() -> str:
    return secrets.token_hex(16)


def record_value(token: str) -> str:
    return TOKEN_PREFIX + token


def meta_tag(token: str) -> str:
    return f'<meta name="{META_NAME}" content="{token}">'


def short_code(token: str) -> str:
    """El código fácil de copiar y pegar en la descripción de la web: kaizo-4da0a3f2."""
    return CODE_PREFIX + token[:8]


def _matches(value: str, token: str) -> bool:
    """Acepta el valor completo (kaizo-verify=...) o solo el código, sin espacios ni comillas."""
    clean = value.strip().strip("\"'").strip()
    return clean in (record_value(token), token)


def _hosts(domain: str) -> tuple[str, set[str]]:
    host = domain.split(":", 1)[0]
    bare = host.removeprefix("www.")
    return host, {host, bare, f"www.{bare}"}


# ------------------------------------------------------------------ DNS
def _txt_values(name: str) -> Iterator[str]:
    public = dns.resolver.Resolver(configure=False)
    public.nameservers = list(PUBLIC_RESOLVERS)
    resolvers = [public]
    try:
        resolvers.append(dns.resolver.Resolver())
    except dns.exception.DNSException:
        pass
    for resolver in resolvers:
        try:
            answers = resolver.resolve(name, "TXT", lifetime=5)
        except dns.exception.DNSException:
            continue
        for answer in answers:
            yield b"".join(answer.strings).decode("utf-8", errors="ignore")
        return


def check_dns(domain: str, token: str) -> bool:
    host, _ = _hosts(domain)
    bare = host.removeprefix("www.")
    names = dict.fromkeys((f"{DNS_LABEL}.{bare}", f"{DNS_LABEL}.{host}", bare))
    return any(_matches(value, token) for name in names for value in _txt_values(name))


# ------------------------------------------------------------ Web (HTTP)
def _check_file(fetcher: SafeFetcher, domain: str, token: str) -> bool:
    _, allowed = _hosts(domain)
    for path in FILE_PATHS:
        for scheme in ("https", "http"):
            page = fetcher.get(f"{scheme}://{domain}{path}", allowed_hosts=allowed)
            if page is not None and page.status == 200 and _matches(page.text[:500], token):
                return True
    return False


def find_meta_token(html: str) -> list[str]:
    return [a or b for a, b in _META_RE.findall(html[:200_000])]


def head_text(html: str) -> str:
    """Título y metadescripciones de la página: lo que el dueño escribe en la configuración de su web."""
    head = _HEAD_END_RE.split(html[:200_000], maxsplit=1)[0]  # nunca el <body>, donde escriben los visitantes
    return " ".join(part for match in _HEAD_TEXT_RE.findall(head) for part in match if part).lower()


def _check_home(fetcher: SafeFetcher, domain: str, token: str) -> str | None:
    """Una sola visita a la página de inicio sirve para la etiqueta y para el código en la descripción."""
    _, allowed = _hosts(domain)
    for scheme in ("https", "http"):
        page = fetcher.get(f"{scheme}://{domain}/", allowed_hosts=allowed)
        if page is not None and page.status < 400:
            if any(_matches(value, token) for value in find_meta_token(page.text)):
                return "meta"
            return "seo" if short_code(token) in head_text(page.text) else None
    return None


def _check_meta(fetcher: SafeFetcher, domain: str, token: str) -> bool:
    return _check_home(fetcher, domain, token) == "meta"


def check_file(domain: str, token: str, *, allow_private: bool = False) -> bool:
    with SafeFetcher(allow_private=allow_private) as fetcher:
        return _check_file(fetcher, domain, token)


def check_meta(domain: str, token: str, *, allow_private: bool = False) -> bool:
    with SafeFetcher(allow_private=allow_private) as fetcher:
        return _check_meta(fetcher, domain, token)


def check_seo(domain: str, token: str, *, allow_private: bool = False) -> bool:
    with SafeFetcher(allow_private=allow_private) as fetcher:
        return _check_home(fetcher, domain, token) == "seo"


def verify_any(domain: str, token: str, *, allow_private: bool = False) -> str | None:
    """Prueba todas las formas y devuelve la que funcionó ("seo", "meta", "file" o "dns"), o None."""
    with SafeFetcher(allow_private=allow_private, timeout=6.0) as fetcher:
        found = _check_home(fetcher, domain, token)
        if found:
            return found
        if _check_file(fetcher, domain, token):
            return "file"
    return "dns" if check_dns(domain, token) else None
