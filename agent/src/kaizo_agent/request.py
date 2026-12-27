"""Vista neutral de una petición HTTP, independiente del framework."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class InspectedRequest:
    method: str
    path: str  # tal como llegó (puede venir codificada con %xx)
    query_string: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)  # nombres en minúsculas
    client_ip: str = ""
    body: bytes = b""
    content_type: str = ""
    scheme: str = "http"

    @property
    def user_agent(self) -> str:
        return self.headers.get("user-agent", "")
