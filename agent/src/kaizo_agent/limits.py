"""Contadores por IP, lista de bloqueos temporales y utilidades de red.

Todo usa memoria constante por IP (sin listas que crezcan sin control) y se limpia
solo, para que un ataque con miles de IPs no agote la memoria del servidor.
"""

from __future__ import annotations

import ipaddress
import threading
from collections.abc import Callable, Iterable, Mapping

Clock = Callable[[], float]


class SlidingWindowCounter:
    """Ventana deslizante aproximada (dos ventanas fijas ponderadas). O(1) por clave."""

    def __init__(self, window: float, clock: Clock, max_keys: int = 100_000) -> None:
        self.window = window
        self._clock = clock
        self._max_keys = max_keys
        self._data: dict[str, list[float]] = {}  # clave -> [índice de ventana, actual, anterior]
        self._lock = threading.Lock()

    def hit(self, key: str) -> float:
        """Suma una petición y devuelve el total estimado dentro de la ventana."""
        now = self._clock()
        index = now // self.window
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                if len(self._data) >= self._max_keys:
                    self._evict(index)
                entry = [index, 0.0, 0.0]
                self._data[key] = entry
            elif entry[0] != index:
                entry[2] = entry[1] if entry[0] == index - 1 else 0.0
                entry[1] = 0.0
                entry[0] = index
            entry[1] += 1
            elapsed_fraction = (now % self.window) / self.window
            return entry[2] * (1 - elapsed_fraction) + entry[1]

    def _evict(self, index: float) -> None:
        stale = [k for k, v in self._data.items() if v[0] < index - 1]
        for key in stale:
            del self._data[key]
        if len(self._data) >= self._max_keys:  # todas activas: descarta la mitad más antigua
            for key in list(self._data)[: self._max_keys // 2]:
                del self._data[key]


class BanList:
    """IPs bloqueadas temporalmente (también sirve para marcar IPs "en sospecha").

    Con max_seconds, cada reincidencia multiplica por 4 el tiempo de bloqueo
    (15 min → 1 h → 4 h → 24 h): un atacante automatizado que vuelve apenas lo
    sueltan pierde cada vez más tiempo. Las reincidencias se olvidan tras 24 h limpias.
    """

    STRIKE_MEMORY = 86_400.0

    def __init__(self, clock: Clock, max_entries: int = 100_000) -> None:
        self._clock = clock
        self._max = max_entries
        self._until: dict[str, float] = {}
        self._strikes: dict[str, tuple[int, float]] = {}  # ip -> (reincidencias, último bloqueo)
        self._lock = threading.Lock()

    def ban(self, ip: str, seconds: float, max_seconds: float | None = None) -> float:
        """Bloquea la IP y devuelve por cuántos segundos."""
        with self._lock:
            now = self._clock()
            if len(self._until) >= self._max:
                for key in [k for k, v in self._until.items() if v <= now]:
                    del self._until[key]
            duration = seconds
            if max_seconds is not None:
                if len(self._strikes) >= self._max:
                    for key in [k for k, (_, last) in self._strikes.items() if now - last > self.STRIKE_MEMORY]:
                        del self._strikes[key]
                count, last = self._strikes.get(ip, (0, now))
                count = count + 1 if now - last <= self.STRIKE_MEMORY else 1
                self._strikes[ip] = (count, now)
                duration = min(max_seconds, seconds * 4 ** (count - 1))
            self._until[ip] = max(self._until.get(ip, 0.0), now + duration)
            return duration

    def is_banned(self, ip: str) -> bool:
        with self._lock:
            until = self._until.get(ip)
            if until is None:
                return False
            if until <= self._clock():
                del self._until[ip]
                return False
            return True

    def __len__(self) -> int:
        return len(self._until)


class SharedBlocklist:
    """IPs que atacaron otras webs de la red Keizo, recibidas del panel.

    La lista caduca sola si el panel deja de confirmarla (por ejemplo, si se pierde la
    conexión): nunca queda bloqueando con datos viejos.
    """

    def __init__(self, clock: Clock, max_entries: int = 50_000) -> None:
        self._clock = clock
        self._max = max_entries
        self._ips: frozenset[str] = frozenset()
        self._until = 0.0
        self.version = ""
        self._lock = threading.Lock()

    def replace(self, version: str, ips: Iterable[str], ttl: float) -> None:
        valid: set[str] = set()
        for raw in ips:
            if len(valid) >= self._max:
                break
            try:
                valid.add(str(ipaddress.ip_address(str(raw).strip())))
            except ValueError:
                continue
        with self._lock:
            self._ips = frozenset(valid)
            self.version = version
            self._until = self._clock() + ttl

    def refresh(self, version: str, ttl: float) -> None:
        """El panel confirmó que la lista sigue vigente."""
        with self._lock:
            if version == self.version:
                self._until = self._clock() + ttl

    def contains(self, ip: str) -> bool:
        ips, until = self._ips, self._until
        if not ips or self._clock() >= until:
            return False
        if ip in ips:
            return True
        try:
            return str(ipaddress.ip_address(ip.split("%", 1)[0])) in ips
        except ValueError:
            return False

    def __len__(self) -> int:
        return len(self._ips)


class IPMatcher:
    """Comprueba si una IP pertenece a una lista de redes (CIDR)."""

    def __init__(self, cidrs: Iterable[str]) -> None:
        self._networks = tuple(ipaddress.ip_network(c.strip(), strict=False) for c in cidrs if c.strip())

    def __bool__(self) -> bool:
        return bool(self._networks)

    def contains(self, ip: str) -> bool:
        if not self._networks or not ip:
            return False
        try:
            address = ipaddress.ip_address(ip.split("%", 1)[0])
        except ValueError:
            return False
        return any(address in network for network in self._networks)


def resolve_client_ip(peer: str, headers: Mapping[str, str], trusted: IPMatcher, header: str) -> str:
    """IP real del visitante.

    Solo se confía en X-Forwarded-For si la conexión viene de un proxy de confianza;
    si no, cualquier atacante podría falsificarla para esquivar los bloqueos.
    """
    if not trusted or not trusted.contains(peer):
        return peer
    forwarded = headers.get(header, "")
    hops = [hop.strip() for hop in forwarded.split(",") if hop.strip()]
    for hop in reversed(hops):  # de derecha a izquierda: el primero no confiable es el cliente
        if not trusted.contains(hop):
            return hop
    return hops[0] if hops else peer
