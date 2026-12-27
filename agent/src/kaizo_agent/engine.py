"""Motor de decisión: inspecciona cada petición y decide si pasa o se bloquea."""

from __future__ import annotations

import atexit
import json
import logging
import re
import secrets
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qsl

from .config import AgentConfig
from .events import SecurityEvent
from .limits import BanList, IPMatcher, SharedBlocklist, SlidingWindowCounter, resolve_client_ip
from .normalize import decode, hidden_base64, is_suspicious, variants
from .request import InspectedRequest
from .rules import AI_CRAWLER_RULE, LOW, RULES, T_BODY, T_COOKIE, T_HEADER, T_PATH, T_QUERY, T_UA, Rule

logger = logging.getLogger("kaizo_agent")

EventSink = Callable[[SecurityEvent], None]
Action = Literal["allow", "block", "monitor"]

_FORM = "application/x-www-form-urlencoded"
_TEXT_TYPES = ("text/", "application/xml", "application/graphql", "application/soap+xml")
_MAX_JSON_STRINGS = 2048
_MAX_JSON_DEPTH = 32
_SNIPPET = 120
_HIDDEN_TARGETS = frozenset({T_QUERY, T_BODY, T_COOKIE})  # dónde se buscan ataques escondidos en base64
_PROMPT_BOOST = 2  # en rutas de IA, la inyección de prompt pesa más
_NETWORK_TTL = 3600.0
# Marca que se agrega a las reglas del evento con el que se expulsó la IP (p. ej. "ip-ban-900s"):
# el Centro en vivo del panel muestra la expulsión en ese mismo instante.
BAN_RULE_PREFIX = "ip-ban-"

# Un navegador de verdad siempre manda estas cabeceras; un script que se hace pasar por Chrome, no.
_BROWSER_UA = re.compile(r"mozilla/5\.0.{0,200}?(?:chrome|firefox|safari|edg)/", re.S)
_GOOD_CRAWLERS = re.compile(
    r"googlebot|bingbot|applebot|duckduckbot|yandex|baiduspider|facebookexternalhit|twitterbot|slackbot"
    r"|whatsapp|linkedinbot|telegrambot|discordbot|pinterest"
)


@dataclass(frozen=True, slots=True)
class Match:
    rule: str
    category: str
    score: int
    target: str
    snippet: str


@dataclass(frozen=True, slots=True)
class Decision:
    action: Action
    status: int = 200
    score: int = 0
    matches: tuple[Match, ...] = ()
    event: SecurityEvent | None = None
    retry_after: int | None = None

    @property
    def blocked(self) -> bool:
        return self.action == "block"


ALLOW = Decision("allow")


class Stats:
    """Contadores acumulados, seguros entre hilos."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.inspected = 0
        self.blocked = 0
        self.monitored = 0
        self.by_category: Counter[str] = Counter()

    def count_request(self) -> None:
        with self._lock:
            self.inspected += 1

    def count_event(self, action: str, categories: Iterable[str]) -> None:
        with self._lock:
            if action == "block":
                self.blocked += 1
            else:
                self.monitored += 1
            self.by_category.update(categories)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "inspected": self.inspected,
                "blocked": self.blocked,
                "monitored": self.monitored,
                "by_category": dict(self.by_category),
            }


class Kaizo:
    """El agente. Crea una instancia por aplicación y compártela entre peticiones."""

    def __init__(
        self,
        config: AgentConfig | None = None,
        *,
        sinks: Iterable[EventSink] = (),
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        reporter: Any | None = None,
    ) -> None:
        self.config = config or AgentConfig.from_env()
        self.stats = Stats()
        self._clock = clock
        self._wall_clock = wall_clock
        cfg = self.config

        active = [r for r in RULES if r.id not in cfg.disabled_rules and (r.id != AI_CRAWLER_RULE or cfg.block_ai_crawlers)]
        self._rules: dict[str, tuple[Rule, ...]] = {
            target: tuple(sorted((r for r in active if target in r.targets), key=lambda r: -r.score))
            for target in (T_PATH, T_QUERY, T_BODY, T_COOKIE, T_HEADER, T_UA)
        }
        self._requests = SlidingWindowCounter(cfg.rate_limit_window, clock)
        self._violations = SlidingWindowCounter(cfg.rate_limit_window * 5, clock)
        self._logins = SlidingWindowCounter(cfg.login_window, clock)
        self._blocks = SlidingWindowCounter(cfg.block_window, clock)
        self._bans = BanList(clock)
        self._suspects = BanList(clock)
        self.network = SharedBlocklist(clock)
        self._allow = IPMatcher(cfg.allow_ips)
        self._trusted = IPMatcher(cfg.trusted_proxies)
        self._skip = tuple(p.lower() for p in cfg.skip_paths)
        self._login_paths = tuple(p.lower().rstrip("/") for p in cfg.login_paths)
        self._ai_paths = tuple(p.lower().rstrip("/") for p in cfg.ai_paths if p.strip("/"))

        self._sinks: list[EventSink] = [_log_event, *sinks]
        self.reporter = reporter
        if self.reporter is None and cfg.reporting_enabled:
            from .reporter import Reporter, http_transport

            assert cfg.api_key and cfg.endpoint  # garantizado por reporting_enabled
            self.reporter = Reporter(
                http_transport(cfg.endpoint, cfg.api_key),
                stats_provider=self.stats.snapshot,
                mode=cfg.mode,
                interval=cfg.report_interval,
                blocklist_version=lambda: self.network.version,
                on_response=self.apply_panel_response,
            )
            atexit.register(self.reporter.close)
        if self.reporter is not None:
            self._sinks.append(self.reporter.submit)

    # ------------------------------------------------------------------ API
    def client_ip(self, peer: str, headers: dict[str, str]) -> str:
        return resolve_client_ip(peer, headers, self._trusted, self.config.client_ip_header)

    def should_read_body(self, method: str, content_type: str) -> bool:
        if method.upper() not in ("POST", "PUT", "PATCH", "DELETE"):
            return False
        ctype = content_type.split(";", 1)[0].strip().lower()
        return ctype == _FORM or ctype.endswith("json") or ctype.startswith(_TEXT_TYPES)

    def inspect(self, request: InspectedRequest) -> Decision:
        """Decide qué hacer con una petición. Nunca lanza excepciones hacia la app."""
        try:
            return self._inspect(request)
        except Exception:  # un fallo del agente jamás debe tumbar el sitio
            logger.exception("Keizo: error inspeccionando la petición; se deja pasar")
            return ALLOW

    def close(self) -> None:
        if self.reporter is not None:
            self.reporter.close()

    def apply_panel_response(self, data: dict[str, Any]) -> None:
        """Aplica lo que responde el panel: por ahora, la lista de atacantes de la red Keizo."""
        blocklist = data.get("blocklist")
        if not isinstance(blocklist, dict) or not isinstance(blocklist.get("version"), str):
            return
        ttl = blocklist.get("ttl", _NETWORK_TTL)
        ttl = float(ttl) if isinstance(ttl, int | float) and 0 < ttl <= 86_400 else _NETWORK_TTL
        ips = blocklist.get("ips")
        if isinstance(ips, list):
            self.network.replace(blocklist["version"], (ip for ip in ips if isinstance(ip, str)), ttl)
        else:
            self.network.refresh(blocklist["version"], ttl)

    # -------------------------------------------------------------- interno
    def _ban(self, ip: str) -> float:
        cfg = self.config
        return self._bans.ban(ip, cfg.ban_seconds, cfg.ban_max_seconds)

    def _inspect(self, request: InspectedRequest) -> Decision:
        cfg = self.config
        ip = request.client_ip
        self.stats.count_request()
        if self.reporter is not None:
            self.reporter.ensure_started()

        if self._allow.contains(ip):
            return ALLOW
        path = decode(request.path.split("?", 1)[0])
        if self._skip and path.startswith(self._skip):
            return ALLOW

        if self._bans.is_banned(ip):
            return self._decide(request, (Match("ip-banned", "banned", 5, "ip", ip),), 403)

        if cfg.shared_blocklist and self.network.contains(ip):
            match = Match("network-blocklist", "network", 5, "ip", "atacó otras webs protegidas por Keizo")
            return self._decide(request, (match,), 403)

        if self._requests.hit(ip) > cfg.rate_limit_requests:
            banned = self._ban(ip) if self._violations.hit(ip) >= 3 and cfg.mode == "block" else None
            match = Match("rate-limit", "ratelimit", 5, "ip", f"más de {cfg.rate_limit_requests} peticiones")
            return self._decide(request, (match,), 429, retry_after=int(cfg.rate_limit_window), banned_for=banned)

        if request.method.upper() == "POST" and self._is_login(path) and self._logins.hit(ip) > cfg.login_max_attempts:
            banned = self._ban(ip) if cfg.mode == "block" else None
            match = Match("login-bruteforce", "bruteforce", 5, "path", f"más de {cfg.login_max_attempts} intentos")
            retry = banned if banned is not None else cfg.ban_seconds
            return self._decide(request, (match,), 429, retry_after=int(retry), banned_for=banned)

        matches = self._evaluate(request, path)
        score = sum(m.score for m in matches)
        # Escudo anti-IA: si esta IP ya atacó hace poco, sus variantes se bloquean con menos evidencia.
        suspect = cfg.suspect_seconds > 0 and self._suspects.is_banned(ip)
        threshold = min(cfg.block_threshold, cfg.suspect_threshold) if suspect else cfg.block_threshold
        if score < threshold:
            return ALLOW
        if score < cfg.block_threshold:
            matches = (*matches, Match("adaptive-repeat", "adaptive", 0, "ip", "ya atacó antes: se bloquean sus variantes"))
        banned = self._ban(ip) if self._blocks.hit(ip) >= cfg.ban_after_blocks and cfg.mode == "block" else None
        return self._decide(request, matches, 403, banned_for=banned)

    def _is_login(self, path: str) -> bool:
        clean = path.rstrip("/")
        return any(clean == p or clean.endswith(p) for p in self._login_paths)

    def _is_ai_path(self, path: str) -> bool:
        clean = path.rstrip("/")
        return any(clean == p or clean.startswith(p + "/") for p in self._ai_paths)

    def _evaluate(self, request: InspectedRequest, decoded_path: str) -> tuple[Match, ...]:
        cfg = self.config
        found: dict[str, Match] = {}

        def add(match: Match) -> None:
            found.setdefault(match.rule, match)

        method = request.method.upper()
        if method not in cfg.allowed_methods:
            add(Match("protocol-method", "protocol", 5, "method", method))
        if len(request.path) + len(request.query_string) > cfg.max_url_length:
            add(Match("protocol-url-length", "protocol", 5, "path", f"{len(request.path)} caracteres"))
        if not request.user_agent:
            add(Match("protocol-no-user-agent", "protocol", 2, "header", "sin User-Agent"))
        elif _fake_browser(request.headers):
            add(Match("bot-fake-browser", "aibot", LOW, "header", "dice ser un navegador pero le faltan sus cabeceras"))

        for target, raw in self._values(request, add):
            decoded = decoded_path if target == T_PATH else decode(raw)
            self._scan(target, decoded, found, add)
            if target in _HIDDEN_TARGETS:
                hidden = hidden_base64(raw)
                if hidden is not None:
                    revealed = decode(hidden)
                    if self._scan(target, revealed, found, add):
                        add(Match("evasion-base64", "evasion", LOW, target, _snippet(revealed, 0)))

        if self._ai_paths and self._is_ai_path(decoded_path):
            for rule_id, match in list(found.items()):
                if match.category == "promptinj":
                    boosted = min(5, match.score + _PROMPT_BOOST)
                    found[rule_id] = Match(match.rule, match.category, boosted, match.target, match.snippet)
        return tuple(sorted(found.values(), key=lambda m: -m.score))

    def _scan(self, target: str, decoded: str, found: dict[str, Match], add: Callable[[Match], None]) -> bool:
        """Evalúa las reglas de un destino sobre un valor ya normalizado. True si encontró algo nuevo."""
        suspicious = is_suspicious(decoded)
        forms = variants(decoded)
        before = len(found)
        for rule in self._rules[target]:
            if rule.id in found or not (suspicious or rule.always):
                continue
            for form in forms:
                hit = rule.pattern.search(form)
                if hit:
                    add(Match(rule.id, rule.category, rule.score, target, _snippet(form, hit.start())))
                    break
        return len(found) > before

    def _values(self, request: InspectedRequest, add: Callable[[Match], None]) -> Iterator[tuple[str, str]]:
        cfg = self.config
        yield T_PATH, request.path
        if request.query_string:
            yield from ((T_QUERY, v) for v in self._parse_form(request.query_string, add))
        headers = request.headers
        for name, value in headers.items():
            if name == "cookie":
                for part in value.split(";"):
                    _, _, cookie_value = part.partition("=")
                    if cookie_value:
                        yield T_COOKIE, cookie_value
            elif value:
                if name == "user-agent":
                    yield T_UA, value
                yield T_HEADER, value
        if request.body:
            body = request.body[: cfg.max_body_bytes]
            ctype = request.content_type.split(";", 1)[0].strip().lower()
            text = body.decode("utf-8", errors="replace")
            if ctype == _FORM:
                yield from ((T_BODY, v) for v in self._parse_form(text, add))
            elif ctype.endswith("json"):
                try:
                    yield from ((T_BODY, v) for v in _json_strings(json.loads(text)))
                except (ValueError, RecursionError):
                    yield T_BODY, text
            else:
                yield T_BODY, text

    def _parse_form(self, text: str, add: Callable[[Match], None]) -> Iterator[str]:
        try:
            pairs = parse_qsl(text, keep_blank_values=True, max_num_fields=self.config.max_params)
        except ValueError:
            add(Match("protocol-too-many-params", "protocol", 5, "query", "demasiados parámetros"))
            pairs = parse_qsl(text[:65536], keep_blank_values=True)[: self.config.max_params]
        for key, value in pairs:
            yield key
            yield value

    def _decide(
        self,
        request: InspectedRequest,
        matches: tuple[Match, ...],
        status: int,
        retry_after: int | None = None,
        banned_for: float | None = None,
    ) -> Decision:
        action: Action = "block" if self.config.mode == "block" else "monitor"
        categories = tuple(dict.fromkeys(m.category for m in matches))
        rules = tuple(m.rule for m in matches)
        if banned_for is not None:  # esta petición hizo que se expulsara la IP
            rules = (*rules, f"{BAN_RULE_PREFIX}{int(banned_for)}s")
        if self.config.suspect_seconds > 0 and "banned" not in categories:
            self._suspects.ban(request.client_ip, self.config.suspect_seconds)  # queda en sospecha
        event = SecurityEvent(
            id=secrets.token_hex(8),
            timestamp=self._wall_clock(),
            action=action,
            status=status,
            client_ip=request.client_ip,
            method=request.method.upper()[:16],
            path=request.path[:512],
            score=sum(m.score for m in matches),
            categories=categories,
            rules=rules,
            snippet=matches[0].snippet if matches else "",
            user_agent=request.user_agent[:256],
        )
        self.stats.count_event(action, categories)
        for sink in self._sinks:
            try:
                sink(event)
            except Exception:
                logger.exception("Keizo: error en un receptor de eventos")
        return Decision(
            action=action,
            status=status if action == "block" else 200,
            score=event.score,
            matches=matches,
            event=event,
            retry_after=retry_after,
        )


def _fake_browser(headers: Mapping[str, str]) -> bool:
    """El User-Agent dice Chrome/Firefox/Safari, pero faltan las cabeceras que todo navegador real envía."""
    ua = headers.get("user-agent", "").lower()
    if not _BROWSER_UA.search(ua) or _GOOD_CRAWLERS.search(ua):
        return False
    return not (headers.get("accept-language") or headers.get("sec-fetch-mode") or headers.get("sec-ch-ua"))


def _snippet(text: str, start: int) -> str:
    begin = max(0, start - 20)
    return text[begin : begin + _SNIPPET].replace("\n", "\\n").replace("\r", "\\r")


def _json_strings(data: Any) -> Iterator[str]:
    """Recorre un JSON y devuelve claves y textos (con límites de tamaño y profundidad)."""
    stack: list[tuple[Any, int]] = [(data, 0)]
    emitted = 0
    while stack and emitted < _MAX_JSON_STRINGS:
        value, depth = stack.pop()
        if depth > _MAX_JSON_DEPTH:
            continue
        if isinstance(value, str):
            emitted += 1
            yield value
        elif isinstance(value, dict):
            for key, item in value.items():
                emitted += 1
                yield str(key)
                stack.append((item, depth + 1))
        elif isinstance(value, list):
            stack.extend((item, depth + 1) for item in value)


def _log_event(event: SecurityEvent) -> None:
    verb = "Bloqueado" if event.action == "block" else "Detectado (modo monitor)"
    logger.warning(
        "%s [%s] %s %s %s puntaje=%d id=%s",
        verb,
        ",".join(event.categories),
        event.client_ip,
        event.method,
        event.path[:120],
        event.score,
        event.id,
    )
