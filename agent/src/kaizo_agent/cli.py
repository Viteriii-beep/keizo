"""Línea de comandos: kaizo-agent proxy | selftest | version"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Sequence

from . import __version__
from .config import AgentConfig
from .engine import Kaizo
from .rules import CATEGORY_LABELS
from .samples import ATTACKS, BENIGN


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kaizo-agent", description="Keizo: protección en tiempo real para tu web.")
    sub = parser.add_subparsers(dest="command", required=True)

    proxy = sub.add_parser("proxy", help="Protege cualquier app poniéndose delante de ella.")
    proxy.add_argument("--upstream", required=True, help="Dirección de tu app, por ejemplo http://127.0.0.1:3000")
    proxy.add_argument("--host", default="0.0.0.0", help="Interfaz donde escuchar (por defecto 0.0.0.0)")  # noqa: S104
    proxy.add_argument("--port", type=int, default=8080)
    proxy.add_argument("--mode", choices=["block", "monitor"])
    proxy.add_argument("--api-key", help="Clave del agente (o variable KAIZO_API_KEY)")
    proxy.add_argument("--endpoint", help="URL del panel de Keizo (o variable KAIZO_ENDPOINT)")
    proxy.add_argument("--trusted-proxy", action="append", default=None, help="CIDR de un proxy de confianza (repetible)")

    sub.add_parser("selftest", help="Mide la efectividad del agente con ataques reales y tráfico normal.")
    sub.add_parser("version", help="Muestra la versión.")

    args = parser.parse_args(argv)
    if args.command == "version":
        print(f"kaizo-agent {__version__}")
        return 0
    if args.command == "selftest":
        return selftest()
    return run_proxy(args)


def run_proxy(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from .proxy import build_proxy_app
    except ImportError:
        print('Falta instalar los extras del proxy: pip install "kaizo-agent[proxy]"', file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    config = AgentConfig.from_env(
        mode=args.mode,
        api_key=args.api_key,
        endpoint=args.endpoint,
        trusted_proxies=tuple(args.trusted_proxy) if args.trusted_proxy else None,
    )
    app = build_proxy_app(args.upstream, config)
    print(f"Keizo protegiendo {args.upstream} en http://{args.host}:{args.port} (modo {config.mode})")
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False, server_header=False, log_level="warning")
    return 0


def selftest() -> int:
    logging.getLogger("kaizo_agent").setLevel(logging.CRITICAL)  # sin ruido en pantalla
    agent = Kaizo(AgentConfig(rate_limit_requests=10**9, ban_after_blocks=10**9, login_max_attempts=10**9, suspect_seconds=0))

    caught: Counter[str] = Counter()
    total: Counter[str] = Counter()
    missed: list[str] = []
    false_positives: list[str] = []
    timings: list[float] = []

    for index, sample in enumerate(ATTACKS):
        start = time.perf_counter()
        decision = agent.inspect(sample.to_request(ip=f"198.51.100.{index % 250}"))
        timings.append(time.perf_counter() - start)
        total[sample.category] += 1
        if decision.blocked:
            caught[sample.category] += 1
        else:
            missed.append(f"{sample.category}: {sample.name}")

    for index, sample in enumerate(BENIGN):
        start = time.perf_counter()
        decision = agent.inspect(sample.to_request(ip=f"192.0.2.{index % 250}"))
        timings.append(time.perf_counter() - start)
        if decision.blocked:
            rules = ", ".join(m.rule for m in decision.matches)
            false_positives.append(f"{sample.name} ({rules})")

    attacks_caught = sum(caught.values())
    rows: dict[str, tuple[int, int]] = defaultdict(lambda: (0, 0))
    for category, count in total.items():
        rows[category] = (caught[category], count)

    print(f"\nKaizo Agent {__version__} · prueba de efectividad\n")
    print(f"{'Tipo de ataque':<44}{'Bloqueados':>12}")
    print("-" * 56)
    for category, (ok, count) in sorted(rows.items(), key=lambda item: -item[1][1]):
        print(f"{CATEGORY_LABELS.get(category, category):<44}{ok:>5} / {count:<5}")
    print("-" * 56)
    print(f"{'Ataques bloqueados':<44}{attacks_caught:>5} / {len(ATTACKS):<5} ({attacks_caught / len(ATTACKS):.1%})")
    print(f"{'Visitas normales bloqueadas por error':<44}{len(false_positives):>5} / {len(BENIGN):<5}")
    average_ms = sum(timings) / len(timings) * 1000
    print(f"{'Tiempo promedio por petición':<44}{average_ms:>8.3f} ms\n")
    for item in missed:
        print(f"  [NO BLOQUEADO] {item}")
    for item in false_positives:
        print(f"  [FALSO POSITIVO] {item}")
    return 0 if not missed and not false_positives else 1


if __name__ == "__main__":
    raise SystemExit(main())
