"""Exceso de peticiones, fuerza bruta, bloqueos temporales y lectura segura de la IP."""

from __future__ import annotations

import pytest

from kaizo_agent import AgentConfig, InspectedRequest
from kaizo_agent.limits import IPMatcher, SlidingWindowCounter, resolve_client_ip


def get(ip: str = "203.0.113.1", path: str = "/", method: str = "GET") -> InspectedRequest:
    return InspectedRequest(method=method, path=path, headers={"user-agent": "Mozilla/5.0"}, client_ip=ip)


def test_rate_limit_returns_429_and_recovers(make_agent, clock) -> None:
    agent = make_agent(rate_limit_requests=5, rate_limit_window=60)
    for _ in range(5):
        assert not agent.inspect(get()).blocked
    decision = agent.inspect(get())
    assert decision.blocked and decision.status == 429
    assert decision.retry_after == 60
    assert not agent.inspect(get(ip="203.0.113.2")).blocked  # otras IPs no se ven afectadas
    clock.advance(130)
    assert not agent.inspect(get()).blocked


def test_repeated_rate_limit_abuse_gets_banned(make_agent, clock) -> None:
    agent = make_agent(rate_limit_requests=2, rate_limit_window=10, ban_seconds=300)
    for _ in range(6):
        agent.inspect(get())
    clock.advance(25)  # pasó la ventana, pero la IP quedó bloqueada
    decision = agent.inspect(get())
    assert decision.blocked
    assert decision.matches[0].category == "banned"
    clock.advance(300)
    assert not agent.inspect(get()).blocked


def test_login_bruteforce_is_stopped(make_agent) -> None:
    agent = make_agent(login_max_attempts=3, login_window=300, ban_seconds=600)
    for _ in range(3):
        assert not agent.inspect(get(path="/wp-login.php", method="POST")).blocked
    decision = agent.inspect(get(path="/wp-login.php", method="POST"))
    assert decision.blocked and decision.matches[0].category == "bruteforce"
    # Queda bloqueada en todo el sitio, no solo en el login.
    assert agent.inspect(get(path="/productos")).blocked


def test_login_in_subfolder_is_detected(make_agent) -> None:
    agent = make_agent(login_max_attempts=1)
    agent.inspect(get(path="/blog/wp-login.php", method="POST"))
    assert agent.inspect(get(path="/blog/wp-login.php", method="POST")).blocked


def test_attacker_is_banned_after_repeated_attacks(make_agent) -> None:
    agent = make_agent(ban_after_blocks=3)
    for _ in range(3):
        assert agent.inspect(get(path="/.env")).blocked
    decision = agent.inspect(get(path="/"))  # una página normal, pero la IP ya está bloqueada
    assert decision.blocked and decision.matches[0].category == "banned"


def test_the_event_that_bans_the_ip_says_so_for_the_live_center(make_agent) -> None:
    agent = make_agent(ban_after_blocks=3, ban_seconds=900)
    first = [agent.inspect(get(path="/.env")) for _ in range(2)]
    assert all(d.event and not any(r.startswith("ip-ban-") for r in d.event.rules) for d in first)
    third = agent.inspect(get(path="/.env"))  # este intento hace que la expulsen
    assert third.event is not None and third.event.rules[-1] == "ip-ban-900s"
    assert "sensitive" in third.event.categories  # el tipo de ataque no cambia


def test_bruteforce_and_rate_limit_bans_are_marked(make_agent) -> None:
    agent = make_agent(login_max_attempts=1, ban_seconds=600)
    agent.inspect(get(path="/wp-login.php", method="POST"))
    decision = agent.inspect(get(path="/wp-login.php", method="POST"))
    assert decision.event is not None and "ip-ban-600s" in decision.event.rules
    assert decision.retry_after == 600

    limited = make_agent(rate_limit_requests=1, rate_limit_window=10, ban_seconds=300)
    rules = [r for _ in range(6) for d in [limited.inspect(get(ip="203.0.113.7"))] if d.event for r in d.event.rules]
    assert "ip-ban-300s" in rules


def test_monitor_mode_never_marks_a_ban(make_agent) -> None:
    agent = make_agent(mode="monitor", ban_after_blocks=1, login_max_attempts=1)
    decisions = [agent.inspect(get(path="/.env")) for _ in range(3)]
    decisions += [agent.inspect(get(path="/wp-login.php", method="POST")) for _ in range(3)]
    assert not any(r.startswith("ip-ban-") for d in decisions if d.event for r in d.event.rules)


def test_allowlisted_ips_are_never_blocked(make_agent) -> None:
    agent = make_agent(allow_ips=("10.0.0.0/8",))
    assert not agent.inspect(get(ip="10.1.2.3", path="/.env")).blocked
    assert agent.inspect(get(ip="203.0.113.9", path="/.env")).blocked


def test_monitor_mode_never_bans(make_agent) -> None:
    agent = make_agent(mode="monitor", rate_limit_requests=1, ban_after_blocks=1)
    for _ in range(10):
        assert not agent.inspect(get(path="/.env")).blocked


def test_sliding_window_counts_within_window(clock) -> None:
    counter = SlidingWindowCounter(window=10, clock=clock)
    for _ in range(4):
        counter.hit("a")
    clock.advance(10)
    # La ventana anterior pesa proporcionalmente.
    assert 4 < counter.hit("a") <= 5
    clock.advance(30)
    assert counter.hit("a") == 1


def test_memory_is_bounded(clock) -> None:
    counter = SlidingWindowCounter(window=10, clock=clock, max_keys=100)
    for i in range(1000):
        counter.hit(f"10.0.{i // 250}.{i % 250}")
    assert len(counter._data) <= 100


def test_spoofed_forwarded_header_is_ignored_from_untrusted_peer() -> None:
    trusted = IPMatcher(["10.0.0.0/8"])
    headers = {"x-forwarded-for": "1.1.1.1"}
    assert resolve_client_ip("203.0.113.66", headers, trusted, "x-forwarded-for") == "203.0.113.66"


def test_real_ip_is_read_through_trusted_proxies() -> None:
    trusted = IPMatcher(["10.0.0.0/8"])
    headers = {"x-forwarded-for": "198.51.100.7, 10.0.0.2"}
    assert resolve_client_ip("10.0.0.1", headers, trusted, "x-forwarded-for") == "198.51.100.7"


def test_attacker_cannot_hide_behind_injected_forwarded_hops() -> None:
    trusted = IPMatcher(["10.0.0.0/8"])
    # El atacante envía "1.1.1.1" falso; el proxy agrega su IP real a la derecha.
    headers = {"x-forwarded-for": "1.1.1.1, 203.0.113.50"}
    assert resolve_client_ip("10.0.0.1", headers, trusted, "x-forwarded-for") == "203.0.113.50"


@pytest.mark.parametrize("bad", [{"mode": "attack"}, {"block_threshold": 0}, {"endpoint": "ftp://x", "api_key": "k"}])
def test_invalid_configuration_is_rejected(bad) -> None:
    with pytest.raises(ValueError):
        AgentConfig(**bad)


def test_api_key_requires_endpoint() -> None:
    with pytest.raises(ValueError):
        AgentConfig(api_key="kz_abc")


def test_config_from_environment() -> None:
    config = AgentConfig.from_env(
        {"KAIZO_MODE": "monitor", "KAIZO_TRUSTED_PROXIES": "10.0.0.0/8, 172.16.0.0/12", "KAIZO_RATE_LIMIT": "50"},
        block_threshold=7,
    )
    assert config.mode == "monitor"
    assert config.trusted_proxies == ("10.0.0.0/8", "172.16.0.0/12")
    assert config.rate_limit_requests == 50
    assert config.block_threshold == 7


def test_unknown_option_is_reported() -> None:
    with pytest.raises(TypeError):
        AgentConfig.from_env({}, api_keyy="typo")
