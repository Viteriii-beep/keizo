"""Envío de eventos al panel de Keizo en segundo plano.

Diseño:
- Nunca bloquea ni hace lenta la app: los eventos van a una cola y un hilo los envía en lotes.
- Si el panel no responde, reintenta con espera creciente y no pierde los eventos (hasta un límite).
- Seguro con servidores que crean procesos hijos (gunicorn, uwsgi): cada proceso arranca su propio hilo.
- Envía un latido periódico para que el panel sepa que el agente está activo.
- La respuesta del panel trae la lista de atacantes de la red Keizo (solo cuando cambia).
"""

from __future__ import annotations

import json
import logging
import os
import platform
import socket
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable
from typing import Any

from .events import SecurityEvent

logger = logging.getLogger("kaizo_agent")

# Devuelve False si falló; True o el JSON de la respuesta si el panel lo recibió.
Transport = Callable[[dict[str, Any]], bool | dict[str, Any]]
REPORT_PATH = "/api/v1/agent/report"
_MAX_RESPONSE = 2_000_000


def http_transport(endpoint: str, api_key: str, timeout: float = 5.0) -> Transport:
    """Transporte HTTP con la librería estándar (sin dependencias)."""
    if not endpoint.startswith(("https://", "http://")):
        raise ValueError("El endpoint debe ser http(s)")
    url = endpoint.rstrip("/") + REPORT_PATH
    from . import __version__

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
        "User-Agent": f"kaizo-agent/{__version__}",
    }

    def send(payload: dict[str, Any]) -> bool | dict[str, Any]:
        request = urllib.request.Request(  # noqa: S310 - el esquema se valida arriba
            url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                if not 200 <= response.status < 300:
                    return False
                try:
                    data = json.loads(response.read(_MAX_RESPONSE))
                except ValueError:
                    return True
                return data if isinstance(data, dict) else True
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                logger.error("Keizo: la clave del agente fue rechazada por el panel (HTTP %s)", exc.code)
            return False
        except (urllib.error.URLError, OSError, ValueError):
            return False

    return send


class Reporter:
    def __init__(
        self,
        transport: Transport,
        *,
        stats_provider: Callable[[], dict[str, Any]],
        mode: str = "block",
        interval: float = 5.0,
        heartbeat_interval: float = 60.0,
        batch_size: int = 200,
        max_queue: int = 5000,
        clock: Callable[[], float] = time.monotonic,
        blocklist_version: Callable[[], str] | None = None,
        on_response: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        from . import __version__

        self._transport = transport
        self._stats_provider = stats_provider
        self._blocklist_version = blocklist_version
        self._on_response = on_response
        self._interval = interval
        self._heartbeat_interval = heartbeat_interval
        self._batch_size = batch_size
        self._max_queue = max_queue
        self._clock = clock
        self.agent_info = {
            "version": __version__,
            "mode": mode,
            "hostname": socket.gethostname()[:255],
            "runtime": f"python {platform.python_version()}",
        }
        self.sent = 0
        self.dropped = 0
        self.failures = 0
        self._lock = threading.Lock()
        self._queue: deque[SecurityEvent] = deque()
        self._last_stats: dict[str, int] = {"inspected": 0, "blocked": 0, "monitored": 0}
        self._last_contact = float("-inf")
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._pid = os.getpid()

    # ---------------------------------------------------------------- público
    def submit(self, event: SecurityEvent) -> None:
        self.ensure_started()
        with self._lock:
            if len(self._queue) >= self._max_queue:
                self.dropped += 1
                return
            self._queue.append(event)
            should_wake = len(self._queue) >= self._batch_size
        if should_wake:
            self._wake.set()

    def ensure_started(self) -> None:
        """Arranca el hilo la primera vez (y otra vez si el proceso fue clonado con fork)."""
        if self._thread is not None and self._pid == os.getpid() and self._thread.is_alive():
            return
        with self._lock:
            if self._pid != os.getpid():  # proceso hijo: empieza de cero
                self._pid = os.getpid()
                self._queue.clear()
                self._thread = None
            if self._thread is None or not self._thread.is_alive():
                self._stop.clear()
                self._thread = threading.Thread(target=self._run, name="kaizo-reporter", daemon=True)
                self._thread.start()

    def flush(self, *, force_heartbeat: bool = False) -> bool:
        """Envía lo pendiente. Devuelve False si el panel no respondió."""
        for _ in range(20):  # como máximo 20 lotes por pasada
            with self._lock:
                batch = [self._queue[i] for i in range(min(self._batch_size, len(self._queue)))]
            heartbeat_due = self._clock() - self._last_contact >= self._heartbeat_interval
            if not batch and not (force_heartbeat or heartbeat_due):
                return True
            stats = self._stats_provider()
            payload: dict[str, Any] = {
                "agent": self.agent_info,
                "stats": {k: max(0, int(stats.get(k, 0)) - self._last_stats[k]) for k in self._last_stats},
                "events": [event.to_dict() for event in batch],
            }
            if self._blocklist_version is not None:
                payload["blocklist_version"] = self._blocklist_version()
            result = self._transport(payload)
            if result is False or result is None:
                self.failures += 1
                return False
            if isinstance(result, dict) and self._on_response is not None:
                try:
                    self._on_response(result)
                except Exception:
                    logger.exception("Keizo: respuesta del panel inválida")
            with self._lock:
                for _ in batch:
                    self._queue.popleft()
            self._last_stats = {k: int(stats.get(k, 0)) for k in self._last_stats}
            self._last_contact = self._clock()
            self.sent += len(batch)
            force_heartbeat = False
            if not batch:
                return True
        return True

    def close(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout)
        try:
            self.flush()
        except Exception:
            logger.exception("Keizo: no se pudieron enviar los últimos eventos")

    @property
    def pending(self) -> int:
        return len(self._queue)

    # ---------------------------------------------------------------- interno
    def _run(self) -> None:
        delay = self._interval
        first = True
        while not self._stop.is_set():
            self._wake.wait(timeout=0 if first else delay)
            self._wake.clear()
            if self._stop.is_set():
                break
            try:
                ok = self.flush(force_heartbeat=first)
            except Exception:
                logger.exception("Keizo: error enviando eventos")
                ok = False
            first = False
            delay = self._interval if ok else min(delay * 2, 60.0)
