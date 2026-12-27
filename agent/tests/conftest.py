from __future__ import annotations

import pytest

from kaizo_agent import AgentConfig, Kaizo


class FakeClock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def make_agent(clock: FakeClock):
    """Crea un agente con reloj controlado y sin envío al panel."""

    def factory(**options) -> Kaizo:
        return Kaizo(AgentConfig(**options), clock=clock, wall_clock=lambda: 1_700_000_000.0)

    return factory
