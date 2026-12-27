"""Conectar una web con solo su link: detección de plataforma y vigilancia 24/7."""

from __future__ import annotations

import dataclasses
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app import config
from app.db import SessionLocal, utcnow
from app.models import Site, SiteCheck, User
from app.routes import dashboard, public
from app.scanner.net import Page, TargetError
from app.scanner.platform import detect_platform
from app.services import monitor
from app.services import sites as sites_service
from app.services.monitor import CheckResult
from app.services.protection import badge_svg

from .conftest import unique_domain


def page(body: str = "<html></html>", **headers: str) -> Page:
    return Page(url="https://tienda.com/", status=200, headers=httpx.Headers(headers), body=body.encode(), elapsed_ms=120)


# ------------------------------------------------------ Detección de plataforma
@pytest.mark.parametrize(
    ("sample", "expected"),
    [
        (page(**{"x-shopid": "123"}), "shopify"),
        (page('<link href="//cdn.shopify.com/s/files/theme.css">'), "shopify"),
        (page(**{"x-wix-request-id": "abc"}), "wix"),
        (page('<img src="https://static1.squarespace.com/a.png">'), "squarespace"),
        (page('<html data-wf-site="65a1">'), "webflow"),
        (page('<script src="https://d26lpennugtm8s.cloudfront.net/x.js"></script><!-- tiendanube -->'), "tiendanube"),
        (page('<meta name="generator" content="WordPress 6.5">'), "wordpress"),
        (page('<link rel="stylesheet" href="/wp-content/themes/x/style.css">'), "wordpress"),
        (page('<meta name="generator" content="Joomla! - Open Source Content Management">'), "joomla"),
        (page('<script src="/_next/static/chunks/main.js"></script>'), "nextjs"),
        (page(**{"set-cookie": "csrftoken=abc; Path=/"}), "django"),
        (page(server="uvicorn"), "python"),
        (page(**{"x-powered-by": "PHP/8.3.1"}), "php"),
        (page(**{"x-powered-by": "Express"}), "node"),
        (page("<html><body>Hola</body></html>"), "web"),
    ],
)
def test_platform_is_detected_from_what_a_browser_sees(sample: Page, expected: str) -> None:
    assert detect_platform(sample).key == expected


def test_closed_platforms_win_over_generic_signals() -> None:
    # Una tienda Shopify que enlaza un blog en WordPress sigue siendo Shopify.
    sample = page('<a href="https://blog.com/wp-content/x">blog</a>', **{"x-shopid": "1"})
    assert detect_platform(sample).key == "shopify"
    assert detect_platform(sample).hosted


# -------------------------------------------------------- Conectar con el link
@pytest.fixture
def live_checks(monkeypatch):
    """Activa la revisión al conectar, con una internet simulada."""
    patched = dataclasses.replace(config.settings, monitor_enabled=True)
    monkeypatch.setattr(dashboard, "settings", patched)
    answers: dict[str, CheckResult | Exception] = {}
    seen: list[str] = []

    def fake_check(domain: str, *, allow_private: bool, timeout: float = 10.0) -> CheckResult:
        seen.append(domain)
        answer = answers.get(domain, CheckResult(ok=True, status=200, response_ms=150, tls_status="ok", platform="web"))
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(monitor, "check_site", fake_check)
    return answers, seen


def connect(client: TestClient, link: str):
    return client.post("/panel/sitios", data={"domain": link}, follow_redirects=False)


def site_by_id(site_id: int) -> Site:
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        assert site is not None
        return site


def test_panel_asks_only_for_the_link(user_client: TestClient) -> None:
    html = user_client.get("/panel").text
    assert "Conecta tu web" in html and 'placeholder="https://tuweb.com"' in html
    assert ">Conectar</button>" in html and "data-once" in html


def test_pasting_the_full_link_connects_the_site_at_once(user_client: TestClient, live_checks) -> None:
    answers, seen = live_checks
    domain = unique_domain("tienda")
    expires = (utcnow() + timedelta(days=61)).replace(hour=0, minute=0, second=0, microsecond=0)
    answers[domain] = CheckResult(
        ok=True, status=200, response_ms=318, tls_status="ok", tls_expires_at=expires, platform="shopify"
    )
    response = connect(user_client, f"https://{domain.upper()}/productos?ref=ig")
    assert response.status_code == 303
    assert seen == [domain]  # se visitó una sola vez, con el dominio limpio

    site_id = int(response.headers["location"].rsplit("/", 1)[1])
    site = site_by_id(site_id)
    assert site.domain == domain and site.platform == "shopify"
    assert site.monitor_status == "up" and site.monitor_response_ms == 318 and site.tls_status == "ok"
    with SessionLocal() as db:
        assert db.scalar(select(func.count()).select_from(SiteCheck).where(SiteCheck.site_id == site_id)) == 1

    html = user_client.get(response.headers["location"]).text
    assert "Vigilando 24/7 · Shopify" in html and "318" in html and "Centro en vivo" in html
    assert "Tu web ya está conectada y vigilada" in html
    # Al confirmar, las instrucciones de su plataforma van primero y marcadas.
    confirm = user_client.get(f"/panel/sitios/{site_id}/confirmar").text
    assert "cómo hacerlo en Shopify" in confirm
    assert 'class="how-mine"><span class="how-name">Shopify</span><span class="how-tag">Tu web</span>Tienda online' in confirm


def test_a_link_that_does_not_exist_is_rejected(user_client: TestClient, live_checks) -> None:
    answers, _ = live_checks
    domain = unique_domain("typo")
    answers[domain] = TargetError(f"No encontramos el dominio {domain}. Revisa que esté bien escrito.")
    response = connect(user_client, f"https://{domain}")
    assert response.status_code == 400 and "No encontramos el dominio" in response.text
    assert f'value="https://{domain}"' in response.text  # no tiene que volver a escribirlo
    with SessionLocal() as db:
        assert db.scalar(select(Site).where(Site.domain == domain)) is None


def test_a_site_that_is_down_still_connects(user_client: TestClient, live_checks) -> None:
    answers, _ = live_checks
    domain = unique_domain("caida")
    answers[domain] = CheckResult(ok=False, error="timed out", tls_status="unavailable")
    response = connect(user_client, domain)
    assert response.status_code == 303
    html = user_client.get(response.headers["location"]).text
    assert "Confirmando" in html and "Sin HTTPS" in html  # una falla se confirma antes de avisar


def test_connecting_has_an_abuse_limit(user_client: TestClient, live_checks) -> None:
    from app.web import limiter

    for _ in range(30):
        assert limiter.allow("connect:testclient", limit=30, window_seconds=600)
    assert connect(user_client, unique_domain()).status_code == 429


def test_without_live_checks_nothing_is_fetched(user_client: TestClient, monkeypatch) -> None:
    def boom(*_args, **_kwargs):
        raise AssertionError("no debe salir a internet")

    monkeypatch.setattr(monitor, "check_site", boom)
    assert connect(user_client, unique_domain()).status_code == 303


# ------------------------------------------------------------ Vigilancia 24/7
def new_site(user_client: TestClient) -> int:
    response = connect(user_client, unique_domain("vigilada"))
    return int(response.headers["location"].rsplit("/", 1)[1])


def apply(site_id: int, result: CheckResult, minutes_ago: float = 0) -> Site:
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        assert site is not None
        monitor.record(db, site, result, utcnow() - timedelta(minutes=minutes_ago))
        db.commit()
        return site


UP = CheckResult(ok=True, status=200, response_ms=200, tls_status="ok", platform="wordpress")
DOWN = CheckResult(ok=False, error="timed out")


def test_one_failure_is_confirmed_before_calling_the_site_down(user_client: TestClient) -> None:
    site_id = new_site(user_client)
    apply(site_id, UP, 10)
    assert apply(site_id, DOWN, 2).monitor_status == "up"  # una sola falla: todavía no
    assert apply(site_id, DOWN).monitor_status == "down"
    html = user_client.get("/panel").text
    assert "Web caída" in html
    assert apply(site_id, UP).monitor_status == "up"
    assert "Web caída" not in user_client.get("/panel").text


def test_uptime_is_the_real_share_of_successful_checks(user_client: TestClient) -> None:
    site_id = new_site(user_client)
    for minutes_ago, result in ((30, UP), (25, UP), (20, DOWN), (15, UP)):
        apply(site_id, result, minutes_ago)
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        assert site is not None
        data = monitor.summary(db, site, utcnow())
        assert monitor.uptime_by_site(db, [site_id], utcnow()) == {site_id: "75 %"}
    assert data is not None and data["uptime"] == "75 %"
    states = [hour["state"] for hour in data["hours"]]
    assert len(states) == 24 and "partial" in states and "down" not in states


def test_failing_sites_are_rechecked_within_a_minute(user_client: TestClient) -> None:
    site_id = new_site(user_client)
    apply(site_id, UP, 2)
    with SessionLocal() as db:
        assert site_id not in {s.id for s in monitor.due_sites(db, utcnow(), limit=10_000)}
    apply(site_id, DOWN, 2)
    with SessionLocal() as db:
        assert site_id in {s.id for s in monitor.due_sites(db, utcnow(), limit=10_000)}


def test_a_watch_round_checks_due_sites_and_saves_the_results(user_client: TestClient) -> None:
    site_id = new_site(user_client)
    checked: list[str] = []

    def fake(domain: str, *, allow_private: bool) -> CheckResult:
        checked.append(domain)
        return CheckResult(ok=True, status=200, response_ms=95, tls_status="ok", platform="wix")

    assert monitor.run_due(SessionLocal, allow_private=True, check=fake, limit=10_000) >= 1
    site = site_by_id(site_id)
    assert site.domain in checked and site.platform == "wix" and site.monitor_status == "up"


def test_unknown_domains_count_as_down_without_crashing(monkeypatch) -> None:
    def gone(*_args, **_kwargs):
        raise TargetError("No encontramos el dominio")

    monkeypatch.setattr(monitor, "check_site", gone)
    result = monitor.safe_check("ya-no-existe.com", allow_private=False)
    assert not result.ok and "No encontramos" in result.error


def test_old_history_is_pruned(user_client: TestClient) -> None:
    site_id = new_site(user_client)
    apply(site_id, UP, minutes_ago=60 * 24 * 31)
    apply(site_id, UP)
    with SessionLocal() as db:
        monitor.prune(db, utcnow())
        assert db.scalar(select(func.count()).select_from(SiteCheck).where(SiteCheck.site_id == site_id)) == 1


def test_site_page_shows_the_watch_card(user_client: TestClient, verified_site) -> None:
    site_id, _domain = verified_site
    expires = utcnow() + timedelta(days=40, hours=1)
    apply(site_id, dataclasses.replace(UP, tls_expires_at=expires, response_ms=240))
    html = user_client.get(f"/panel/sitios/{site_id}").text
    assert "Vigilancia 24/7" in html and "Disponibilidad 24&nbsp;h" in html and "100 %" in html
    assert "SSL vence en" in html and "40 <small>días</small>" in html and "240 <small>ms</small>" in html
    assert html.count('class="uptime-bar') == 24
    # WordPress: se recomienda el modo proxy primero.
    assert "Tu web usa WordPress" in html
    assert html.index("kaizo-agent proxy") < html.index("KaizoMiddleware")


def test_hosted_platforms_need_nothing_installed(user_client: TestClient, verified_site) -> None:
    site_id, _domain = verified_site
    apply(site_id, dataclasses.replace(UP, platform="shopify"))
    html = user_client.get(f"/panel/sitios/{site_id}").text
    assert "Shopify cuida tu servidor" in html and "no hay nada que instalar" in html
    assert "kaizo-agent proxy" not in html and "Bloqueados hoy" not in html
    assert "Sello de confianza" in html


def test_the_seal_says_watched_only_for_verified_sites_checked_recently(user_client: TestClient, verified_site) -> None:
    site_id, _domain = verified_site
    public_id = site_by_id(site_id).public_id
    apply(site_id, UP)
    assert "Vigilado 24/7" in user_client.get(f"/badge/{public_id}.svg").text
    apply(site_id, UP, minutes_ago=public.BADGE_WATCH_WINDOW.total_seconds() / 60 + 5)
    assert "Protección inactiva" in user_client.get(f"/badge/{public_id}.svg").text
    assert "Vigilado" not in badge_svg(active=True, blocked=3, watched=True)


def test_unverified_sites_never_get_the_watched_seal(user_client: TestClient) -> None:
    site_id = new_site(user_client)
    apply(site_id, UP)
    assert "Protección inactiva" in user_client.get(f"/badge/{site_by_id(site_id).public_id}.svg").text


def test_add_site_service_records_the_first_check(user_client: TestClient) -> None:
    owner_id = site_by_id(new_site(user_client)).user_id
    with SessionLocal() as db:
        account = db.get(User, owner_id)
        assert account is not None
        site = sites_service.add_site(db, account, unique_domain("servicio"), probe=lambda _domain: UP)
        assert site.monitor_status == "up" and site.platform == "wordpress"
