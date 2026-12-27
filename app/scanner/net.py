"""Red segura: valida dominios y hace peticiones sin permitir ataques SSRF.

El escáner recibe dominios escritos por desconocidos, así que nunca debe
conectarse a direcciones internas (127.0.0.1, 10.x, 192.168.x, la nube, etc.).
"""

from __future__ import annotations

import ipaddress
import re
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

USER_AGENT = "KaizoScanner/0.2 (+analisis de seguridad)"
MAX_BODY = 512 * 1024
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
DOMAIN_RE = re.compile(rf"^(?:{_LABEL}\.)+[a-z][a-z0-9-]{{0,61}}[a-z0-9]$")


class TargetError(ValueError):
    """Error con un mensaje listo para mostrarle al usuario."""


def normalize_domain(raw: str) -> str:
    """Convierte lo que escribe el usuario ('https://MiNegocio.com/x') en 'minegocio.com'."""
    text = (raw or "").strip().lower()
    if not text:
        raise TargetError("Escribe el dominio de tu web, por ejemplo: minegocio.com")
    if "://" not in text:
        text = "http://" + text
    try:
        host = urlsplit(text).hostname or ""
        host = host.rstrip(".").encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        host = ""
    if len(host) > 253 or not DOMAIN_RE.match(host):
        raise TargetError("Ese dominio no parece válido. Escríbelo así: minegocio.com")
    return host


@dataclass
class Page:
    url: str
    status: int
    headers: httpx.Headers
    body: bytes
    elapsed_ms: int
    redirects: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def is_https(self) -> bool:
        return self.url.startswith("https://")


class SafeFetcher:
    """Cliente HTTP que revisa cada salto (incluidas redirecciones) antes de conectarse."""

    def __init__(self, allow_private: bool = False, timeout: float = 8.0) -> None:
        self.allow_private = allow_private
        self.last_error = ""
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        self._secure = httpx.Client(verify=True, timeout=timeout, follow_redirects=False, headers=headers)
        # Sin verificar certificados a propósito: así podemos analizar webs con SSL roto y reportarlo.
        self._insecure = httpx.Client(verify=False, timeout=timeout, follow_redirects=False, headers=headers)  # noqa: S501

    def __enter__(self) -> SafeFetcher:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._secure.close()
        self._insecure.close()

    def check_host(self, host: str) -> None:
        """Falla si el dominio no existe o apunta a una red privada."""
        if not host:
            raise TargetError("Dirección inválida.")
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, UnicodeError) as exc:
            raise TargetError(f"No encontramos el dominio {host}. Revisa que esté bien escrito.") from exc
        if self.allow_private:
            return
        for info in infos:
            address = str(info[4][0]).split("%", 1)[0]
            if not ipaddress.ip_address(address).is_global:
                raise TargetError("Ese dominio apunta a una red privada y no lo podemos analizar.")

    def get(
        self,
        url: str,
        *,
        insecure: bool = False,
        allowed_hosts: set[str] | None = None,
        max_redirects: int = 5,
        max_bytes: int = MAX_BODY,
    ) -> Page | None:
        """Descarga una página siguiendo redirecciones seguras. Devuelve None si falla."""
        client = self._insecure if insecure else self._secure
        redirects: list[str] = []
        current = url
        start = time.perf_counter()
        try:
            for _ in range(max_redirects + 1):
                parts = urlsplit(current)
                host = parts.hostname or ""
                if parts.scheme not in ("http", "https"):
                    return None
                if allowed_hosts is not None and host not in allowed_hosts:
                    return None
                self.check_host(host)
                with client.stream("GET", current) as resp:
                    location = resp.headers.get("location")
                    if resp.is_redirect and location:
                        redirects.append(current)
                        current = urljoin(current, location)
                        continue
                    body = bytearray()
                    for chunk in resp.iter_bytes():
                        body.extend(chunk)
                        if len(body) >= max_bytes:
                            break
                    return Page(
                        url=current,
                        status=resp.status_code,
                        headers=resp.headers,
                        body=bytes(body[:max_bytes]),
                        elapsed_ms=int((time.perf_counter() - start) * 1000),
                        redirects=redirects,
                    )
            self.last_error = "demasiadas redirecciones"
            return None
        except (TargetError, httpx.HTTPError, OSError) as exc:
            self.last_error = str(exc)[:200] or exc.__class__.__name__
            return None
