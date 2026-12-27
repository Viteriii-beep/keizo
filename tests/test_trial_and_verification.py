"""Prueba Pro de 3 días y verificación fácil del sitio (etiqueta, archivo, DNS y detección automática)."""

from __future__ import annotations

import re
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import app.routes.public as public
import app.services.sites as sites_service
from app.db import SessionLocal, utcnow
from app.models import User
from app.services import plans
from app.services.verification import check_file, check_meta, check_seo, find_meta_token, short_code, verify_any

from .conftest import signup, unique_domain

TOKEN = "4da0a3f22e34867f412936a8a5cc5c12"


def get_user(email: str) -> User:
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        return user


def set_trial(email: str, days_from_now: float) -> None:
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        user.trial_until = utcnow() + timedelta(days=days_from_now)
        db.commit()


# ------------------------------------------------------------ Prueba Pro
def test_new_accounts_get_three_days_of_pro(browser: TestClient) -> None:
    email = signup(browser)
    user = get_user(email)
    assert user.trial_until is not None
    assert timedelta(days=2, hours=23) < user.trial_until - utcnow() <= timedelta(days=3)
    assert plans.plan_for(user).key == "pro"
    assert not plans.has_paid_pro(user)
    panel = browser.get("/panel").text
    nav = panel.split("</header>")[0]
    button = nav.split("nav-upgrade", 1)[1].split("</a>", 1)[0]
    assert ">Activar Pro<" in button and "días" not in button  # botón arriba, sin contador
    assert 'href="/precios"' in button  # abre Precios, donde se elige y se paga
    assert "Prueba Pro · quedan 3 días" in panel  # menú de la cuenta
    assert 'action="/salir"' in panel
    assert "Tu prueba Pro termina en 3 días" in panel  # aviso en el panel
    assert "Prueba Pro · 0 de 10 sitios" in panel


def test_the_trial_notice_shows_only_once_at_the_start(browser: TestClient) -> None:
    email = signup(browser)
    notice = "Tu prueba Pro termina en"
    assert notice in browser.get("/panel").text  # al principio sí
    assert notice not in browser.get("/panel").text  # después ya no molesta
    response = browser.post("/panel/sitios", data={"domain": unique_domain()}, follow_redirects=False)
    assert notice not in browser.get(response.headers["location"]).text  # tampoco en sus sitios
    panel = browser.get("/panel").text
    assert ">Activar Pro<" in panel and "Prueba Pro · quedan 3 días" in panel  # el plan sigue a la vista, sin aviso
    assert get_user(email).trial_notice_seen_at is not None


def test_the_free_plan_notice_is_unchanged_after_the_trial(browser: TestClient) -> None:
    email = signup(browser)
    browser.get("/panel")  # vio el aviso de la prueba
    set_trial(email, -0.01)
    assert "Estás en el plan Gratis" in browser.get("/panel").text
    assert "Estás en el plan Gratis" in browser.get("/panel").text


def test_trial_gives_real_pro_privileges(browser: TestClient) -> None:
    signup(browser)
    for _ in range(3):  # el plan Gratis solo permite 1
        assert browser.post("/panel/sitios", data={"domain": unique_domain()}, follow_redirects=False).status_code == 303


def test_after_the_trial_the_account_returns_to_free(browser: TestClient) -> None:
    email = signup(browser)
    set_trial(email, -0.01)
    assert plans.plan_for(get_user(email)).key == "free"
    panel = browser.get("/panel").text
    assert ">Activar Pro<" in panel and "Estás en el plan Gratis" in panel
    browser.post("/panel/sitios", data={"domain": unique_domain()})
    blocked = browser.post("/panel/sitios", data={"domain": unique_domain()})
    assert blocked.status_code == 400


def test_plan_page_explains_the_trial_and_never_charges_without_permission(browser: TestClient) -> None:
    email = signup(browser)
    set_trial(email, 2.5)
    page = browser.get("/cuenta/plan").text
    assert "Prueba Pro" in page and "Quedan 3 días" in page
    assert "nunca te cobramos sin tu permiso" in page
    assert "Suscribirme a Pro · 5 USD/mes" in page


def test_old_accounts_receive_the_trial(browser: TestClient) -> None:
    email = signup(browser)
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        user.trial_until = None
        db.commit()
        assert plans.backfill_trials(db) >= 1
    assert get_user(email).trial_until is not None


def test_pricing_offers_the_free_trial(browser: TestClient) -> None:
    page = browser.get("/precios").text
    assert "Probar 3 días gratis" in page and "3 días de Pro gratis" in page


# --------------------------------------------------- Verificación del sitio
@pytest.mark.parametrize(
    "html",
    [
        f'<head><meta name="kaizo-verify" content="{TOKEN}"></head>',
        f"<head><META content='{TOKEN}' NAME='kaizo-verify' /></head>",
        f'<head><meta name="kaizo-verify" content="kaizo-verify={TOKEN}"></head>',
    ],
)
def test_meta_tag_is_found_in_any_common_format(html: str) -> None:
    assert find_meta_token(html)


class _Site(BaseHTTPRequestHandler):
    routes: ClassVar[dict[str, bytes]] = {}

    def do_GET(self):
        body = self.routes.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def customer_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


def _domain(server) -> str:
    return f"127.0.0.1:{server.server_address[1]}"


def test_meta_tag_verification_against_a_real_page(customer_site) -> None:
    _Site.routes = {
        "/": f'<html><head><title>Mi tienda</title><meta name="kaizo-verify" content="{TOKEN}"></head></html>'.encode()
    }
    assert check_meta(_domain(customer_site), TOKEN, allow_private=True)
    assert verify_any(_domain(customer_site), TOKEN, allow_private=True) == "meta"


def test_file_verification_accepts_the_root_path(customer_site) -> None:
    _Site.routes = {"/": b"<html></html>", "/kaizo-verify.txt": f"kaizo-verify={TOKEN}\n".encode()}
    assert check_file(_domain(customer_site), TOKEN, allow_private=True)


def test_wrong_token_never_verifies(customer_site) -> None:
    _Site.routes = {"/": b'<meta name="kaizo-verify" content="otro-codigo">', "/kaizo-verify.txt": b"kaizo-verify=otro"}
    assert not check_meta(_domain(customer_site), TOKEN, allow_private=True)
    assert not check_file(_domain(customer_site), TOKEN, allow_private=True)


def test_confirm_page_needs_no_code_skills(user_client: TestClient) -> None:
    response = user_client.post("/panel/sitios", data={"domain": "ishop-" + unique_domain()}, follow_redirects=False)
    site_id = response.headers["location"].rsplit("/", 1)[1]
    page = user_client.get(f"/panel/sitios/{site_id}/confirmar").text
    assert "Copia tu código" in page and re.search(r'id="verify-code">kaizo-[0-9a-f]{8}<', page)
    assert "descripción de tu web" in page and "sin tocar código" in page
    assert "Ya lo pegué, comprobar" in page and "data-verify-poll" in page
    # Las formas técnicas siguen disponibles, pero escondidas para quien tenga programador.
    assert "¿Tienes programador?" in page and "WordPress" in page
    assert 'name="kaizo-verify"' in page.replace("&#34;", '"').replace("&quot;", '"')


@pytest.mark.parametrize(
    "head",
    [
        '<meta name="description" content="Las mejores ofertas de Guatemala {code}">',
        "<meta content='Ofertas {code}' property='og:description'>",
        "<title>iShop GT · {code}</title>",
        '<meta name="description" content="Ofertas {upper}">',
    ],
)
def test_code_in_the_description_confirms_the_site(customer_site, head: str) -> None:
    code = short_code(TOKEN)
    html = "<html><head>" + head.format(code=code, upper=code.upper()) + "</head><body>Hola</body></html>"
    _Site.routes = {"/": html.encode()}
    assert check_seo(_domain(customer_site), TOKEN, allow_private=True)
    assert verify_any(_domain(customer_site), TOKEN, allow_private=True) == "seo"


def test_a_visitor_cannot_confirm_a_site_by_writing_the_code_in_a_comment(customer_site) -> None:
    code = short_code(TOKEN)
    body = f"<p>Reseña: {code}</p><svg><title>{code}</title></svg>"
    _Site.routes = {"/": f"<html><head><title>Tienda</title></head><body>{body}</body></html>".encode()}
    assert not check_seo(_domain(customer_site), TOKEN, allow_private=True)


def test_another_users_code_never_confirms(customer_site) -> None:
    _Site.routes = {"/": f'<head><meta name="description" content="{short_code("f" * 32)}"></head>'.encode()}
    assert not check_seo(_domain(customer_site), TOKEN, allow_private=True)


def test_panel_status_endpoint_verifies_automatically(user_client: TestClient, monkeypatch) -> None:
    response = user_client.post("/panel/sitios", data={"domain": unique_domain()}, follow_redirects=False)
    site_id = int(response.headers["location"].rsplit("/", 1)[1])
    monkeypatch.setattr(sites_service, "verify_any", lambda *a, **k: None)
    assert user_client.get(f"/panel/sitios/{site_id}/verificacion.json").json() == {"verified": False}
    monkeypatch.setattr(sites_service, "verify_any", lambda *a, **k: "meta")
    assert user_client.get(f"/panel/sitios/{site_id}/verificacion.json").json() == {"verified": True}
    assert "Esperando al agente" in user_client.get(f"/panel/sitios/{site_id}").text


def test_one_button_checks_every_method(user_client: TestClient, monkeypatch) -> None:
    response = user_client.post("/panel/sitios", data={"domain": unique_domain()}, follow_redirects=False)
    site_id = int(response.headers["location"].rsplit("/", 1)[1])
    monkeypatch.setattr(sites_service, "verify_any", lambda *a, **k: "file")
    done = user_client.post(f"/panel/sitios/{site_id}/verificar", follow_redirects=False)
    assert done.status_code == 303 and done.headers["location"] == f"/panel/sitios/{site_id}?activada=1"


def test_anonymous_status_endpoint(browser: TestClient, monkeypatch) -> None:
    domain = unique_domain()
    browser.get("/verificar", params={"d": domain})
    monkeypatch.setattr(public, "verify_any", lambda *a, **k: "dns")
    assert browser.get("/verificar/estado", params={"d": domain}).json() == {"verified": True}
