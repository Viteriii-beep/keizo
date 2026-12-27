"""Contraseñas, tokens de sesión y claves del agente.

- Contraseñas: scrypt (memoria-intensivo, resistente a fuerza bruta con GPU), sal única.
- Tokens y claves: aleatorios criptográficos; en la base solo se guarda su hash SHA-256,
  así que una filtración de la base no expone sesiones ni claves utilizables.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_KEY_LENGTH = 32
API_KEY_PREFIX = "kz_"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_KEY_LENGTH)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, expected = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode("utf-8"), salt=_unb64(salt), n=int(n), r=int(r), p=int(p), dklen=len(_unb64(expected))
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, _unb64(expected))


# Hash de una contraseña cualquiera: se usa para que "usuario no existe" tarde lo mismo
# que "contraseña incorrecta" y así no se pueda averiguar qué correos están registrados.
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(16))


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def new_api_key() -> tuple[str, str, str]:
    """Devuelve (clave completa, hash para guardar, prefijo visible)."""
    key = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return key, hash_token(key), key[:10]
