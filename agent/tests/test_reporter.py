"""Envío de eventos al panel: lotes, reintentos, latidos y límites de memoria."""

from __future__ import annotations

from kaizo_agent import SecurityEvent
from kaizo_agent.cli import main
from kaizo_agent.reporter import Reporter


def event(i: int = 0) -> SecurityEvent:
    return SecurityEvent(
        id=f"{i:016x}",
        timestamp=1_700_000_000.0 + i,
        action="block",
        status=403,
        client_ip="203.0.113.5",
        method="GET",
        path="/.env",
        score=5,
        categories=("sensitive",),
        rules=("path-dotfile",),
        snippet="/.env",
        user_agent="curl/8",
    )


class Recorder:
    def __init__(self, fail_times: int = 0) -> None:
        self.payloads: list[dict] = []
        self.fail_times = fail_times

    def __call__(self, payload: dict) -> bool:
        if self.fail_times > 0:
            self.fail_times -= 1
            return False
        self.payloads.append(payload)
        return True


def make(transport, **kwargs) -> Reporter:
    stats = {"inspected": 0, "blocked": 0, "monitored": 0}
    reporter = Reporter(transport, stats_provider=lambda: dict(stats), **kwargs)
    reporter.stats = stats  # type: ignore[attr-defined]
    return reporter


def test_events_are_sent_in_batches_with_agent_info() -> None:
    transport = Recorder()
    reporter = make(transport, batch_size=2)
    for i in range(5):
        reporter._queue.append(event(i))
    assert reporter.flush()
    assert [len(p["events"]) for p in transport.payloads] == [2, 2, 1]
    assert transport.payloads[0]["agent"]["version"]
    assert reporter.pending == 0 and reporter.sent == 5


def test_failed_send_keeps_events_for_retry() -> None:
    transport = Recorder(fail_times=1)
    reporter = make(transport)
    reporter._queue.append(event())
    assert not reporter.flush()
    assert reporter.pending == 1 and reporter.failures == 1
    assert reporter.flush()
    assert reporter.pending == 0


def test_stats_are_sent_as_deltas() -> None:
    transport = Recorder()
    reporter = make(transport, heartbeat_interval=0)
    reporter.stats.update(inspected=100, blocked=3)  # type: ignore[attr-defined]
    reporter.flush(force_heartbeat=True)
    reporter.stats.update(inspected=150, blocked=4)  # type: ignore[attr-defined]
    reporter.flush(force_heartbeat=True)
    assert transport.payloads[0]["stats"]["inspected"] == 100
    assert transport.payloads[1]["stats"] == {"inspected": 50, "blocked": 1, "monitored": 0}


def test_queue_is_bounded_and_counts_drops() -> None:
    reporter = make(Recorder(), max_queue=3)
    reporter._thread = object()  # type: ignore[assignment]  # evita arrancar el hilo en esta prueba
    reporter.ensure_started = lambda: None  # type: ignore[method-assign]
    for i in range(10):
        reporter.submit(event(i))
    assert reporter.pending == 3 and reporter.dropped == 7


def test_background_thread_delivers_and_close_flushes() -> None:
    transport = Recorder()
    reporter = make(transport, interval=0.05)
    reporter.submit(event(1))
    reporter.close(timeout=2)
    sent_ids = [e["id"] for p in transport.payloads for e in p["events"]]
    assert sent_ids == [event(1).id]


def test_cli_selftest_passes(capsys) -> None:
    assert main(["selftest"]) == 0
    output = capsys.readouterr().out
    assert "100.0%" in output
    assert "0 / " in output


def test_cli_version(capsys) -> None:
    assert main(["version"]) == 0
    assert "kaizo-agent" in capsys.readouterr().out
