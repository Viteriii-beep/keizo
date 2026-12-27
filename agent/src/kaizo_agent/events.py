"""Evento de seguridad: lo que el agente registra y envía al panel cuando detiene algo."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    id: str
    timestamp: float
    action: str  # "block" o "monitor"
    status: int
    client_ip: str
    method: str
    path: str
    score: int
    categories: tuple[str, ...]
    rules: tuple[str, ...]
    snippet: str
    user_agent: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["categories"] = list(self.categories)
        data["rules"] = list(self.rules)
        return data
