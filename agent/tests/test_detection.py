"""Efectividad: todos los ataques bloqueados, ninguna visita normal bloqueada."""

from __future__ import annotations

import time

import pytest

from kaizo_agent import AgentConfig, InspectedRequest, Kaizo
from kaizo_agent.normalize import decode
from kaizo_agent.samples import ATTACKS, BENIGN

UNLIMITED = {"rate_limit_requests": 10**9, "ban_after_blocks": 10**9, "login_max_attempts": 10**9, "suspect_seconds": 0}


@pytest.fixture(scope="module")
def agent() -> Kaizo:
    return Kaizo(AgentConfig(**UNLIMITED))


@pytest.mark.parametrize("sample", ATTACKS, ids=lambda s: s.name)
def test_attack_is_blocked_with_the_right_category(agent: Kaizo, sample) -> None:
    decision = agent.inspect(sample.to_request())
    assert decision.blocked, f"No se bloqueó: {sample.name}"
    categories = {m.category for m in decision.matches}
    assert sample.category in categories, f"{sample.name}: esperaba {sample.category}, obtuvo {categories}"


@pytest.mark.parametrize("sample", BENIGN, ids=lambda s: s.name)
def test_legitimate_traffic_is_never_blocked(agent: Kaizo, sample) -> None:
    decision = agent.inspect(sample.to_request())
    assert not decision.blocked, f"Falso positivo en '{sample.name}': {[m.rule for m in decision.matches]}"


def test_corpus_is_large_enough_to_be_meaningful() -> None:
    assert len(ATTACKS) >= 140
    assert len(BENIGN) >= 90
    assert len({s.category for s in ATTACKS}) >= 12


def test_inspection_is_fast(agent: Kaizo) -> None:
    requests = [s.to_request() for s in BENIGN]
    start = time.perf_counter()
    for request in requests * 5:
        agent.inspect(request)
    average_ms = (time.perf_counter() - start) / (len(requests) * 5) * 1000
    assert average_ms < 5, f"Inspección demasiado lenta: {average_ms:.2f} ms"


def test_huge_malicious_input_does_not_hang(agent: Kaizo) -> None:
    """Protección contra ReDoS: entradas enormes y patológicas se procesan rápido."""
    payloads = ["<" * 60_000, "'" + " or" * 20_000, "{{" * 30_000, "../" * 20_000]
    for payload in payloads:
        request = InspectedRequest(
            method="POST",
            path="/api",
            headers={"user-agent": "test", "content-type": "text/plain"},
            body=payload.encode(),
            content_type="text/plain",
            client_ip="203.0.113.5",
        )
        start = time.perf_counter()
        agent.inspect(request)
        assert time.perf_counter() - start < 1.0


REDOS_SEEDS = [
    "<",
    "<a ",
    "' or ",
    "${",
    "{{",
    "{{ x",
    "../",
    "; cat ",
    "union ",
    "select ",
    "/*",
    "javascript:",
    "() {",
    "\n",
    "$(",
    "&& ",
    "char(1,",
    "sleep(",
    '"',
    "x=",
]


@pytest.mark.parametrize("seed", REDOS_SEEDS)
def test_every_rule_stays_fast_on_pathological_input(seed: str) -> None:
    """Ninguna regla puede tardar más de 0,25 s con 60 KB de texto diseñado para trabarla."""
    from kaizo_agent.normalize import variants
    from kaizo_agent.rules import RULES

    payload = decode((seed * (60_000 // len(seed)))[:60_000])
    for form in variants(payload):
        for rule in RULES:
            start = time.perf_counter()
            rule.pattern.search(form)
            elapsed = time.perf_counter() - start
            assert elapsed < 0.25, f"{rule.id} tardó {elapsed:.2f}s con {seed!r}"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("%2527", "'"),
        ("%u003cscript%u003e", "<script>"),
        ("&lt;svg&gt;", "<svg>"),
        ("＜SCRIPT＞", "<script>"),
        ("Caf%C3%A9", "café"),
    ],
)
def test_decoding_reveals_hidden_payloads(raw: str, expected: str) -> None:
    assert decode(raw) == expected


def test_monitor_mode_records_but_never_blocks() -> None:
    events = []
    agent = Kaizo(AgentConfig(mode="monitor", **UNLIMITED), sinks=[events.append])
    decision = agent.inspect(ATTACKS[0].to_request())
    assert decision.action == "monitor"
    assert not decision.blocked
    assert decision.status == 200
    assert len(events) == 1 and events[0].action == "monitor"


def test_disabled_rule_is_skipped() -> None:
    agent = Kaizo(AgentConfig(disabled_rules=frozenset({"path-dotfile"}), **UNLIMITED))
    decision = agent.inspect(InspectedRequest(method="GET", path="/.env", headers={"user-agent": "x"}, client_ip="1.2.3.4"))
    assert not decision.blocked


def test_skip_paths_are_not_inspected() -> None:
    agent = Kaizo(AgentConfig(skip_paths=("/admin/editor",), **UNLIMITED))
    request = InspectedRequest(
        method="GET",
        path="/admin/editor",
        query_string="html=%3Cscript%3Ealert(1)%3C/script%3E",
        headers={"user-agent": "x"},
        client_ip="1.2.3.4",
    )
    assert not agent.inspect(request).blocked


def test_event_contains_useful_evidence() -> None:
    events = []
    agent = Kaizo(AgentConfig(**UNLIMITED), sinks=[events.append])
    agent.inspect(ATTACKS[0].to_request(ip="203.0.113.77"))
    event = events[0]
    assert event.client_ip == "203.0.113.77"
    assert "sqli" in event.categories
    assert "or" in event.snippet
    assert len(event.id) == 16


def test_agent_errors_never_break_the_site(monkeypatch) -> None:
    agent = Kaizo(AgentConfig(**UNLIMITED))

    def explode(*_args, **_kwargs):
        raise RuntimeError("bug interno")

    monkeypatch.setattr(agent, "_evaluate", explode)
    assert agent.inspect(ATTACKS[0].to_request()).action == "allow"
