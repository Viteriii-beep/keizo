"""Normalización anti-evasión.

Los atacantes (y cada vez más, las IAs que generan ataques) esconden sus cargas con
codificaciones: %27, %2527, &lt;, ＜, \\u0027, /**/, base64... Antes de evaluar reglas,
convertimos cada valor a su forma "real".
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from urllib.parse import unquote

_PERCENT_U = re.compile(r"%u([0-9a-fA-F]{4})")
_JS_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_INLINE_COMMENT = re.compile(r"/\*.{0,400}?\*/", re.S)
_WHITESPACE = re.compile(r"\s+")
# Un valor que es solo base64 (estándar o para URL), de un tamaño razonable.
_BASE64 = re.compile(r"[A-Za-z0-9+/]{16,4096}={0,2}|[A-Za-z0-9_-]{16,4096}={0,2}")

# Si un valor no tiene ningún carácter ni palabra sospechosa, no puede disparar
# ninguna regla de inyección y nos saltamos la evaluación completa (rendimiento).
SUSPICIOUS = re.compile(
    r"[<>'\"`();|&${}\\\x00\r\n*#=%/:@\[\]!~^]"
    r"|\.\."
    r"|\b(?:union|select|sleep|benchmark|waitfor|outfile|dumpfile|information_schema|pg_catalog"
    r"|sysobjects|syscolumns|sqlite_master|xp_cmdshell|jndi|whoami|ifconfig|ipconfig|uname|mkfifo"
    r"|powershell|pwsh|passwd|shadow|win\.ini|document|window|innerhtml|outerhtml|fromcharcode"
    r"|java\.lang|getruntime|classloader|169\.254|metadata|script)",
)


def _unescape_js(value: str) -> str:
    return _JS_ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), value)


def decode(value: str, rounds: int = 4) -> str:
    """Decodifica %xx y \\uXXXX (varias capas), entidades HTML y Unicode; devuelve en minúsculas."""
    current = value
    for _ in range(rounds):
        decoded = unquote(_PERCENT_U.sub(lambda m: chr(int(m.group(1), 16)), current))
        if "\\" in decoded:
            decoded = _unescape_js(decoded)
        if decoded == current:
            break
        current = decoded
    current = html.unescape(current)
    current = unicodedata.normalize("NFKC", current)
    return current.lower()


def hidden_base64(raw: str) -> str | None:
    """Texto legible escondido en base64, o None.

    Los ataques generados con IA suelen viajar así para esquivar las firmas. Solo se
    devuelve si lo decodificado es texto (no una imagen, un token o datos binarios).
    """
    value = raw.strip().replace(" ", "+")  # en formularios, un "+" sin codificar llega como espacio
    if not 16 <= len(value) <= 4096 or not _BASE64.fullmatch(value):
        return None
    padded = value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4)
    try:
        text = base64.b64decode(padded, validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\r\n")
    if len(text) < 8 or printable < len(text) * 0.95:
        return None
    return text


def compact(value: str) -> str:
    """Quita comentarios en línea y colapsa espacios (evasión tipo UNION/**/SELECT)."""
    return _WHITESPACE.sub(" ", _INLINE_COMMENT.sub(" ", value))


def variants(decoded: str) -> tuple[str, ...]:
    compacted = compact(decoded)
    return (decoded,) if compacted == decoded else (decoded, compacted)


def is_suspicious(decoded: str) -> bool:
    return SUSPICIOUS.search(decoded) is not None
