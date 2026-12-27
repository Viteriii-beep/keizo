"""Alertas por WhatsApp: el código llega al teléfono que se conecta (nunca a la pantalla), los avisos de
ataques reales y de cómo terminaron, y el WhatsApp de Keizo vinculado por QR desde el panel del dueño."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import time
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import app.config as config
import app.routes.whatsapp as wa_routes
import app.services.monitor as monitor
import app.services.sms as sms
import app.services.wa_link as wa_link
import app.services.wa_setup as wa_setup
import app.services.whatsapp as whatsapp
import app.web as web
from app.db import SessionLocal, init_db, utcnow
from app.main import app
from app.models import Site, User, WhatsAppMessage

from .conftest import BROWSER_UA, signup, unique_domain
from .test_live import live_data, poll, send
from .test_sites_and_agent import attack, create_key

CODE = "123456"
ADMIN = ("admin", "clave-de-prueba")
REAL_SEND_TEXT = wa_link.send_text  # antes de que las pruebas lo reemplacen por el teléfono simulado


class LinkedPhone:
    """El WhatsApp de Keizo vinculado por QR, simulado: guarda lo que se habría enviado a cada teléfono."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []
        self.ready = True

    def send_text(self, to: str, text: str) -> str:
        if not self.ready:
            raise wa_link.LinkError("desconectado")
        self.sent.append((to, text))
        return f"3EB0{len(self.sent):04d}"

    def inbox(self, number: str) -> list[str]:
        return [text for to, text in self.sent if to == number]


@pytest.fixture(autouse=True)
def phone(monkeypatch) -> LinkedPhone:
    fake = LinkedPhone()
    monkeypatch.setattr(whatsapp, "new_code", lambda: CODE)
    monkeypatch.setattr(wa_link, "ready", lambda: fake.ready)
    monkeypatch.setattr(wa_link, "send_text", fake.send_text)
    return fake


@pytest.fixture(autouse=True)
def no_numbers_elsewhere() -> None:
    """Cada prueba empieza sin números conectados en otras cuentas (la base de pruebas se comparte)."""
    init_db()  # la base temporal de las pruebas, por si esta es la primera
    with SessionLocal() as db:
        for user in db.scalars(select(User).where(User.whatsapp_number.is_not(None))):
            user.whatsapp_number = None
            user.whatsapp_verified_at = None
        db.commit()


def owner(site_id: int) -> User:
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        assert site is not None
        user = db.get(User, site.user_id)
        assert user is not None
        return user


def messages(site_id: int | None = None, kind: str | None = None) -> list[WhatsAppMessage]:
    with SessionLocal() as db:
        query = select(WhatsAppMessage).order_by(WhatsAppMessage.id)
        if site_id is not None:
            query = query.where(WhatsAppMessage.site_id == site_id)
        if kind is not None:
            query = query.where(WhatsAppMessage.kind == kind)
        return list(db.scalars(query))


def ask_code(client: TestClient, site_id: int, number: str = "5555-1234"):
    form = {"site": site_id, "country": "502", "number": number}
    return client.post("/panel/whatsapp/conectar", data=form, follow_redirects=False)


def connect(client: TestClient, site_id: int, number: str = "5555-1234") -> None:
    assert ask_code(client, site_id, number).headers["location"] == f"/panel/sitios/{site_id}?wa=enviado#whatsapp"
    done = client.post("/panel/whatsapp/confirmar", data={"site": site_id, "code": CODE}, follow_redirects=False)
    assert done.headers["location"] == f"/panel/sitios/{site_id}?wa=conectado#whatsapp"


# ------------------------------------------------------------------ Números
@pytest.mark.parametrize(
    ("country", "number", "expected"),
    [
        ("502", "5555-1234", "50255551234"),
        ("502", "+502 5555 1234", "50255551234"),
        ("502", "502 5555 1234", "50255551234"),  # ya traía el código del país
        ("52", "55 1234 5678", "525512345678"),
        ("1", "(305) 555-0199", "13055550199"),
        ("57", "0057 300 123 4567", "573001234567"),
    ],
)
def test_numbers_are_normalized(country: str, number: str, expected: str) -> None:
    assert whatsapp.normalize(country, number) == expected


@pytest.mark.parametrize(("country", "number"), [("502", "123"), ("502", ""), ("999", "55551234"), ("502", "+0 555")])
def test_bad_numbers_are_rejected(country: str, number: str) -> None:
    with pytest.raises(whatsapp.WhatsAppError):
        whatsapp.normalize(country, number)


def test_numbers_are_shown_masked() -> None:
    assert whatsapp.pretty("50255551234") == "+502 5555 1234"
    assert whatsapp.masked("50255551234") == "+502 •••• 1234"
    assert whatsapp.split("50255551234") == ("502", "5555 1234")


# --------------------------------------------------------- Conectar número
def test_the_live_center_offers_whatsapp_alerts_even_on_the_free_plan(user_client: TestClient, verified_site) -> None:
    site_id, domain = verified_site
    html = user_client.get(f"/panel/sitios/{site_id}").text
    assert "Recibe los ataques en tu WhatsApp" in html and "Gratis" in html
    assert 'action="/panel/whatsapp/conectar"' in html and 'value="502" selected' in html
    assert "Así te llega" not in html and f"Keizo está defendiendo {domain}" not in html  # sin mensajes de ejemplo
    assert "se están activando" not in html and "Modo prueba" not in html
    assert html.index('id="whatsapp"') < html.index("data-live-canvas")  # lo primero del Centro en vivo


def test_the_code_arrives_on_the_phone_and_never_on_the_screen(user_client: TestClient, verified_site, phone) -> None:
    site_id, _ = verified_site
    ask_code(user_client, site_id, "5555 1234")
    [pin] = phone.inbox("50255551234")  # llegó al WhatsApp de ese número
    assert pin.startswith(f"*{CODE}* es tu código para conectar tu WhatsApp a Keizo")
    page = user_client.get(f"/panel/sitios/{site_id}?wa=enviado").text
    assert "Revisa tu WhatsApp" in page and "+502 5555 1234" in page and "Enviado a tu WhatsApp" in page
    assert CODE not in page and "123 456" not in page  # nunca en la pantalla
    assert 'autocomplete="one-time-code"' in page and 'data-countdown="4' in page  # "Reenviar en 0:45"
    [code_message] = [m for m in messages(kind="code") if m.user_id == owner(site_id).id]
    assert code_message.status == "sent" and CODE not in code_message.text  # tampoco se guarda

    wrong = user_client.post("/panel/whatsapp/confirmar", data={"site": site_id, "code": "000000"}, follow_redirects=False)
    assert wrong.headers["location"].endswith("wa_error=codigo#whatsapp")
    assert not whatsapp.connected(owner(site_id))

    user_client.post("/panel/whatsapp/confirmar", data={"site": site_id, "code": CODE})
    user = owner(site_id)
    assert whatsapp.connected(user) and user.whatsapp_number == "50255551234" and user.whatsapp_code_hash is None


def test_once_connected_the_whatsapp_card_disappears(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    connect(user_client, site_id)
    page = user_client.get(f"/panel/sitios/{site_id}?wa=conectado").text
    assert 'id="wa-title"' not in page and "Recibe los ataques en tu WhatsApp" not in page  # la tarjeta ya no está
    assert 'class="wa is-success" data-wa-celebrate' in page and "¡WhatsApp conectado!" in page  # se va sola
    assert 'class="wa-pill is-fresh"' in page and "WhatsApp conectado" in page and "+502 •••• 1234" in page
    page = user_client.get(f"/panel/sitios/{site_id}").text
    assert "WhatsApp activo" in page and 'class="wa is-' not in page


def test_without_a_whatsapp_to_send_from_nobody_can_connect(user_client: TestClient, verified_site, phone) -> None:
    site_id, _ = verified_site
    phone.ready = False  # el WhatsApp de Keizo no está vinculado (ni la API de Meta)
    html = user_client.get(f"/panel/sitios/{site_id}").text
    form = html.split('class="wa-form"', 1)[1].split("</form>", 1)[0]
    assert " disabled" not in form  # país y número siempre se pueden escribir
    assert "se están activando" not in html and "Conecta Keizo con WhatsApp" not in html  # nunca el paso del dueño
    response = ask_code(user_client, site_id)
    assert response.headers["location"].endswith("wa_error=no_disponible#whatsapp")
    assert owner(site_id).whatsapp_pending is None and phone.sent == []
    assert [m for m in messages(kind="code") if m.user_id == owner(site_id).id] == []


def same_session(client: TestClient, local_ip: str = "127.0.0.1") -> TestClient:
    """La misma cuenta, pero visitando desde una conexión que llega desde local_ip."""
    other = TestClient(app, headers={"user-agent": BROWSER_UA}, client=(local_ip, 50000))
    other.cookies = client.cookies
    return other


GOOD_TOKEN = "EAAG" + "x" * 40


GOOD_PASSWORD = "Xk9pQ2mZ"


class AndroidPhone:
    """El celular Android del dueño con la app de SMS, simulado: guarda cada SMS que habría enviado."""

    def __init__(self) -> None:
        self.connected = False
        self.sent: list[tuple[str, str]] = []
        self.log: list[str] = []

    def send(self, to: str, text: str) -> str:
        self.sent.append((to, text))
        return f"sms-{len(self.sent)}"

    def inbox(self, number: str) -> list[str]:
        return [text for to, text in self.sent if to == number]


@pytest.fixture
def android(monkeypatch, phone) -> AndroidPhone:
    """Sin WhatsApp: solo el SMS, simulado. connected=False = Keizo todavía sin nada que envíe.
    log anota «qr» si algo intentara vincular con QR."""
    phone.ready = False
    fake = AndroidPhone()
    monkeypatch.setattr(wa_link, "start", lambda: fake.log.append("qr"))
    monkeypatch.setattr(sms, "configured", lambda: fake.connected)
    monkeypatch.setattr(sms, "send", fake.send)
    return fake


SETUP_WORDS = ("SMS Gateway", "Usuario", "Contraseña", "Descargar la app", "configurar", "Configurar", "se están activando")


def test_without_a_sender_connect_never_shows_setup_steps_qr_or_the_code(
    user_client: TestClient, verified_site, phone, android, monkeypatch
) -> None:
    site_id, _ = verified_site
    published = same_session(user_client)
    monkeypatch.setattr(web, "settings", dataclasses.replace(web.settings, public_url="http://127.0.0.1:8000"))
    here = same_session(user_client)  # también en tu propia computadora
    for client in (here, published):
        card = client.get(f"/panel/sitios/{site_id}").text.split('id="whatsapp"', 1)[1].split("</section>", 1)[0]
        assert "Recibe los ataques en tu celular" in card and 'placeholder="Tu número de celular"' in card
        assert not any(word in card for word in SETUP_WORDS) and "data-wa-qr" not in card

        response = ask_code(client, site_id, "5555 1234")
        assert response.headers["location"] == f"/panel/sitios/{site_id}?wa_error=no_disponible#whatsapp"
        page = client.get(response.headers["location"]).text
        assert "Todavía no podemos enviar el código a tu teléfono." in page and CODE not in page
        assert not any(word in page.split('id="whatsapp"', 1)[1].split("</section>", 1)[0] for word in SETUP_WORDS)
        assert client.get(f"/panel/whatsapp/configurar?site={site_id}&n=50255551234").status_code == 404  # ya no existe
    assert android.log == [] and android.sent == [] and phone.sent == []  # ni QR ni mensajes
    assert owner(site_id).whatsapp_pending is None


def test_with_sms_ready_the_pin_arrives_by_sms_and_the_number_connects(
    user_client: TestClient, verified_site, phone, android
) -> None:
    site_id, _ = verified_site
    android.connected = True
    response = ask_code(user_client, site_id, "5555 1234")
    assert response.headers["location"] == f"/panel/sitios/{site_id}?wa=enviado#whatsapp"  # directo a la casilla del PIN
    assert android.inbox("50255551234") == [
        f"Keizo: {CODE} es tu código para recibir las alertas de tu web. Vence en 10 minutos. No lo compartas."
    ]
    page = user_client.get(response.headers["location"]).text
    assert "Revisa tus mensajes" in page and "por SMS a <strong>+502 5555 1234</strong>" in page and CODE not in page
    confirmed = user_client.post("/panel/whatsapp/confirmar", data={"site": site_id, "code": CODE}, follow_redirects=False)
    assert confirmed.headers["location"].endswith("wa=conectado#whatsapp") and whatsapp.connected(owner(site_id))
    assert "SMS conectado" in user_client.get(confirmed.headers["location"]).text
    assert android.log == [] and phone.sent == []  # nunca un QR ni WhatsApp


def test_attack_alerts_by_sms_go_without_emojis_or_whatsapp_formatting(android) -> None:
    android.connected = True
    params = ["mitienda.com", "Inyección SQL (Crítico)", "203.0.113.9", "*3 intentos* bloqueados.", "https://k/1"]
    result = whatsapp._send("50255551234", "kaizo_ataque_en_curso", params, whatsapp.render("attack", params))
    assert result[0] == "sent"
    [text] = android.inbox("50255551234")
    assert text.startswith("Keizo está defendiendo mitienda.com") and "203.0.113.9" in text and "https://k/1" in text
    assert "🛡" not in text and "*" not in text


# ------------------------------------------- Conectar escaneando un QR (WhatsApp de Keizo vinculado)
KEIZO_NUMBER = "50277778888"


@pytest.fixture
def keizo_whatsapp(monkeypatch, phone) -> LinkedPhone:
    """El WhatsApp de Keizo vinculado y con su número conocido: los clientes conectan escaneando un QR."""
    monkeypatch.setattr(wa_link, "number", lambda: KEIZO_NUMBER)
    return phone


def card_of(client: TestClient, url: str) -> str:
    return client.get(url).text.split('id="whatsapp"', 1)[1].split("</section>", 1)[0]


def test_with_keizo_whatsapp_linked_you_connect_by_scanning_a_qr(user_client: TestClient, verified_site, keizo_whatsapp) -> None:
    site_id, _ = verified_site
    assert "Conectas escaneando un código" in card_of(user_client, f"/panel/sitios/{site_id}")
    response = ask_code(user_client, site_id, "5555 1234")
    assert response.headers["location"] == f"/panel/sitios/{site_id}?#whatsapp"
    assert keizo_whatsapp.sent == []  # sin PIN: nada sale hasta que la persona le escribe a Keizo
    token = owner(site_id).whatsapp_link_token or ""
    assert re.fullmatch(r"KZ-[A-HJKMNP-Z2-9]{6}", token)

    card = card_of(user_client, response.headers["location"])
    assert "Escanea y conecta tu WhatsApp" in card and "Esperando tu mensaje desde <strong>+502 5555 1234</strong>" in card
    assert f"https://wa.me/{KEIZO_NUMBER}?text=" in card and quote(token) in card and 'src="/panel/whatsapp/qr.svg?t=' in card
    assert 'name="code"' not in card and "Keizo nunca ve tus chats" in card
    qr = user_client.get("/panel/whatsapp/qr.svg")
    assert qr.status_code == 200 and qr.headers["content-type"].startswith("image/svg+xml") and "<svg" in qr.text
    assert qr.headers["cache-control"] == "no-store"
    assert user_client.get("/panel/whatsapp/estado").json() == {"state": "scan"}

    assert f'data-wa-done="/panel/sitios/{site_id}?wa=conectado#en-vivo"' in card  # al llegar: la confirmación

    message = whatsapp.LINK_TEXT.format(token=token)
    welcome = whatsapp.handle_link_message("50255551234", message) or ""
    with SessionLocal() as db:
        domain = db.get(Site, site_id).domain  # type: ignore[union-attr]
    assert welcome.startswith(whatsapp.WELCOME_TEXT) and f"🛡️ *Protegiendo:* {domain}" in welcome
    assert "• Detectamos un ataque a tu web" in welcome and "• Tu web deja de responder" in welcome
    assert "📊 *En vivo:* https://" in welcome  # Keizo publicado: el enlace para verlo desde el celular
    user = owner(site_id)
    assert whatsapp.connected(user) and user.whatsapp_number == "50255551234" and user.whatsapp_link_token is None
    assert user_client.get("/panel/whatsapp/estado").json() == {"state": "on"}
    done = user_client.get(f"/panel/sitios/{site_id}?wa=conectado").text
    assert "data-wa-celebrate" in done and "¡WhatsApp conectado!" in done and "+502 •••• 1234" in done
    assert 'id="wa-title"' not in done  # la tarjeta ya no está: queda el indicador junto al reloj
    assert "data-wa-celebrate" not in user_client.get(f"/panel/sitios/{site_id}").text  # solo una vez
    assert user_client.get("/panel/whatsapp/qr.svg").status_code == 404  # ya no hay QR
    assert whatsapp.handle_link_message("50255551234", message) == whatsapp.LINK_EXPIRED_TEXT  # un solo uso


def test_the_qr_only_connects_from_the_number_you_typed_and_expires(
    user_client: TestClient, verified_site, keizo_whatsapp
) -> None:
    site_id, _ = verified_site
    ask_code(user_client, site_id, "5555 1234")
    token = owner(site_id).whatsapp_link_token or ""
    assert whatsapp.handle_link_message("50299990000", f"Código de conexión: {token}") == whatsapp.LINK_OTHER_NUMBER_TEXT
    assert whatsapp.handle_link_message("50255551234", "hola, ¿cómo están?") is None  # otras conversaciones: sin respuesta
    assert whatsapp.handle_link_message("50255551234", "KZ-AAAAAA") == whatsapp.LINK_EXPIRED_TEXT  # código inventado
    assert not whatsapp.connected(owner(site_id))

    with SessionLocal() as db:
        user = db.get(User, owner(site_id).id)
        assert user is not None
        user.whatsapp_code_expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert whatsapp.handle_link_message("50255551234", token.lower()) == whatsapp.LINK_EXPIRED_TEXT
    assert not whatsapp.connected(owner(site_id)) and user_client.get("/panel/whatsapp/estado").json() == {"state": "off"}
    assert user_client.get("/panel/whatsapp/qr.svg").status_code == 404
    assert whatsapp.same_number("525512345678", "5215512345678")  # México lleva un 1 de más en WhatsApp
    assert not whatsapp.same_number("50255551234", "50255551235")


@pytest.fixture
def on_this_computer(user_client: TestClient, monkeypatch) -> TestClient:
    """Keizo sin publicar, abierto en tu computadora, con el WhatsApp vinculado permitido (en las pruebas está apagado)."""
    monkeypatch.setattr(web, "settings", dataclasses.replace(web.settings, public_url="http://127.0.0.1:8000"))
    monkeypatch.setattr(wa_routes, "settings", dataclasses.replace(wa_routes.settings, whatsapp_link_enabled=True))
    for key in ("status", "qr", "qr_at", "seen", "number", "error"):  # se restaura al terminar la prueba
        monkeypatch.setitem(wa_link._state, key, wa_link._state[key])
    return same_session(user_client)


def test_on_your_computer_connect_shows_the_qr_to_activate_keizo_whatsapp_in_the_card(
    user_client: TestClient, verified_site, phone, android, on_this_computer, monkeypatch
) -> None:
    site_id, _ = verified_site
    here = on_this_computer
    response = ask_code(here, site_id, "5555 1234")
    assert response.headers["location"] == f"/panel/sitios/{site_id}?wa=activar&n=50255551234#whatsapp"
    assert android.log == ["qr"]  # se pidió el QR a WhatsApp
    card = card_of(here, response.headers["location"])
    assert "Activa el WhatsApp de Keizo" in card and "+502 5555 1234" in card and "Todavía no podemos" not in card
    assert 'data-wa-activate="/panel/whatsapp/activar/estado"' in card and 'name="number" value="+50255551234"' in card
    assert "Dispositivos vinculados" in card and "Solo tú verás las alertas, en tiempo real" in card
    assert "Tus clientes verán" not in card and "Configuración" not in card  # corto y sin mostrar tu número a nadie

    assert here.get("/panel/whatsapp/activar/estado").json() == {"status": "off", "qr_at": None, "ready": False}
    assert android.log == ["qr", "qr"]  # sin QR vivo: se pide otro
    assert here.get("/panel/whatsapp/activar.svg").status_code == 404
    now = time.time()
    wa_link._state.update(status="qr", qr="2@abc,def,ghi", qr_at=now, seen=now)
    assert here.get("/panel/whatsapp/activar/estado").json() == {"status": "qr", "qr_at": now, "ready": False}
    svg = here.get("/panel/whatsapp/activar.svg")
    assert svg.status_code == 200 and "<svg" in svg.text and svg.headers["cache-control"] == "no-store"

    # Escaneado con ese mismo teléfono: el WhatsApp de Keizo queda vinculado y la tarjeta envía sola el número.
    # Ese escaneo ya probó que el número es tuyo: queda conectado sin un segundo QR y le llega la bienvenida.
    monkeypatch.setattr(wa_link, "number", lambda: "50255551234")
    phone.ready = True
    assert here.get("/panel/whatsapp/activar/estado").json()["ready"] is True
    form = {"site": site_id, "country": "", "number": "+50255551234"}
    sent = here.post("/panel/whatsapp/conectar", data=form, follow_redirects=False)
    assert sent.headers["location"] == f"/panel/sitios/{site_id}?wa=conectado#whatsapp"
    assert whatsapp.connected(owner(site_id)) and owner(site_id).whatsapp_number == "50255551234"
    [welcome] = phone.inbox("50255551234")
    assert welcome.startswith(whatsapp.WELCOME_TEXT) and "Responde *QUITAR*" in welcome
    assert "¡WhatsApp conectado!" in here.get(sent.headers["location"]).text

    # Tras «Quitar número», Conectar con tu mismo número te conecta otra vez al instante: sin QR ni pasos.
    here.post("/panel/whatsapp/quitar", data={"site": site_id})
    assert not whatsapp.connected(owner(site_id))
    again = ask_code(here, site_id, "5555 1234")
    assert again.headers["location"] == f"/panel/sitios/{site_id}?wa=conectado#whatsapp" and whatsapp.connected(owner(site_id))


def test_any_other_number_always_connects_by_scanning_its_qr(
    user_client: TestClient, verified_site, keizo_whatsapp, on_this_computer
) -> None:
    site_id, _ = verified_site
    for client in (user_client, on_this_computer):  # publicado o en tu computadora: un número que no es el de Keizo
        response = ask_code(client, site_id, "5555 1234")
        assert response.headers["location"] == f"/panel/sitios/{site_id}?#whatsapp"
        assert not whatsapp.connected(owner(site_id)) and owner(site_id).whatsapp_link_token
    assert keizo_whatsapp.sent == []


def test_activating_from_the_card_never_happens_when_keizo_is_published(
    user_client: TestClient, verified_site, android, monkeypatch
) -> None:
    site_id, _ = verified_site
    monkeypatch.setattr(wa_routes, "settings", dataclasses.replace(wa_routes.settings, whatsapp_link_enabled=True))
    for client in (user_client, same_session(user_client)):  # publicado (PUBLIC_URL real), aunque venga de 127.0.0.1
        assert ask_code(client, site_id).headers["location"].endswith("wa_error=no_disponible#whatsapp")
        assert "Activa el WhatsApp de Keizo" not in card_of(client, f"/panel/sitios/{site_id}?wa=activar&n=50255551234")
        assert client.get("/panel/whatsapp/activar/estado").status_code == 404
        assert client.get("/panel/whatsapp/activar.svg").status_code == 404
    assert android.log == []


def _jid(value: str) -> SimpleNamespace:
    user, _, server = value.partition("@")
    return SimpleNamespace(User=user, Server=server, RawAgent=0, Device=0, Integrator=0, IsEmpty=not value)


def fake_message(text: str, sender: str = "50255551234@s.whatsapp.net", alt: str = "", **flags) -> SimpleNamespace:
    """Un mensaje como los que entrega neonize al WhatsApp de Keizo."""
    source = SimpleNamespace(
        Sender=_jid(sender),
        SenderAlt=_jid(alt),
        Chat=_jid(flags.get("chat", sender)),
        IsFromMe=flags.get("from_me", False),
        IsGroup=flags.get("group", False),
    )
    info = SimpleNamespace(MessageSource=source, Timestamp=flags.get("stamp", int(time.time())), ID=flags.get("id", ""))
    return SimpleNamespace(Info=info, Message=SimpleNamespace(conversation=text, extendedTextMessage=SimpleNamespace(text="")))


class KeizoClient:
    """El cliente de neonize del WhatsApp de Keizo, simulado: anota lo que responde."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []

    def send_message(self, jid, text: str) -> SimpleNamespace:
        self.sent.append((f"{jid.User}@{jid.Server}", text))
        return SimpleNamespace(ID=f"3EB0R{len(self.sent):03d}")

    def get_pn_from_lid(self, jid) -> SimpleNamespace:
        return _jid(f"{KEIZO_NUMBER}@s.whatsapp.net" if jid.User == "999000111" else "50255551234@s.whatsapp.net")

    def get_me(self) -> SimpleNamespace:
        return SimpleNamespace(JID=_jid(f"{KEIZO_NUMBER}@s.whatsapp.net"), LID=_jid("999000111@lid"))


def test_your_own_keizo_number_connects_at_once_on_your_computer(
    user_client: TestClient, verified_site, keizo_whatsapp, on_this_computer, monkeypatch
) -> None:
    site_id, _ = verified_site
    monkeypatch.setattr(wa_link, "_spawn", lambda work: work())
    # En tu computadora: tu número es el mismo WhatsApp de Keizo (vinculado con tu teléfono). Se conecta al
    # instante, sin QR ni pasos, y la bienvenida llega a tu chat «Tú».
    here = ask_code(on_this_computer, site_id, "7777 8888")
    assert here.headers["location"] == f"/panel/sitios/{site_id}?wa=conectado#whatsapp"
    assert whatsapp.connected(owner(site_id)) and owner(site_id).whatsapp_number == KEIZO_NUMBER
    [welcome] = keizo_whatsapp.inbox(KEIZO_NUMBER)
    assert welcome.startswith(whatsapp.WELCOME_TEXT)
    user_client.post("/panel/whatsapp/quitar", data={"site": site_id})

    # Publicado (desde otro lugar): nunca sin el mensaje del QR, aunque sea el número de Keizo.
    response = ask_code(user_client, site_id, "7777 8888")
    assert response.headers["location"] == f"/panel/sitios/{site_id}?#whatsapp" and not whatsapp.connected(owner(site_id))

    # El QR abre el chat «Tú» del mismo WhatsApp de Keizo: el mensaje sale de ese teléfono (IsFromMe).
    text = whatsapp.LINK_TEXT.format(token=owner(site_id).whatsapp_link_token)
    keizo = KeizoClient()
    own = f"{KEIZO_NUMBER}@s.whatsapp.net"
    wa_link.on_message(keizo, fake_message(text, sender=own, chat="50255551234@s.whatsapp.net", from_me=True))
    assert keizo.sent == [] and not whatsapp.connected(owner(site_id))  # lo que Keizo escribe a otros: ni se lee
    wa_link.on_message(keizo, fake_message(text, sender=own, chat="999000111@lid", from_me=True))  # «Tú», con id oculto
    [(chat, answer)] = keizo.sent
    assert chat == "999000111@lid" and answer.startswith(whatsapp.WELCOME_TEXT)
    assert whatsapp.connected(owner(site_id)) and owner(site_id).whatsapp_number == KEIZO_NUMBER

    # Lo que Keizo mismo envía al chat «Tú» vuelve como mensaje propio: nunca se responde a sí mismo.
    wa_link.on_message(keizo, fake_message("QUITAR", sender=own, chat=own, from_me=True, id="3EB0R001"))
    assert len(keizo.sent) == 1 and whatsapp.connected(owner(site_id))


def test_right_after_scanning_your_own_number_connects_without_waiting_for_whatsapp(
    user_client: TestClient, verified_site, phone, on_this_computer, monkeypatch
) -> None:
    site_id, _ = verified_site
    here = on_this_computer
    monkeypatch.setattr(whatsapp, "settings", dataclasses.replace(whatsapp.settings, whatsapp_link_enabled=True))
    monkeypatch.setattr(wa_link, "installed", lambda: True)
    monkeypatch.setattr(wa_link, "start", lambda: None)
    monkeypatch.setattr(wa_link, "_client", object())
    monkeypatch.setattr(wa_link, "_pending", [])
    phone.ready = False  # escaneado hace un instante: WhatsApp todavía termina de conectar

    # El QR sigue en pantalla: nadie lo escaneó todavía, así que nada se conecta.
    wa_link._state.update(status="qr", qr="2@abc", number=None, seen=time.time())
    assert wa_link.paired_number() is None
    assert here.get("/panel/whatsapp/activar/estado?n=50255551234").json()["ready"] is False

    # Escaneado: WhatsApp ya dio el número. La tarjeta sigue al instante con ese mismo número (no con otro).
    wa_link._state.update(status="qr", qr=None, number="50255551234", seen=time.time())
    assert wa_link.paired_number() == "50255551234"
    assert here.get("/panel/whatsapp/activar/estado?n=50255551234").json()["ready"] is True
    assert here.get("/panel/whatsapp/activar/estado?n=50299998888").json()["ready"] is False
    form = {"site": site_id, "country": "", "number": "+50255551234"}
    sent = here.post("/panel/whatsapp/conectar", data=form, follow_redirects=False)
    assert sent.headers["location"] == f"/panel/sitios/{site_id}?wa=conectado#whatsapp"
    assert whatsapp.connected(owner(site_id)) and owner(site_id).whatsapp_number == "50255551234"

    # La bienvenida sale sola en cuanto WhatsApp termina de conectar, una sola vez.
    assert phone.sent == [] and len(wa_link._pending) == 1
    phone.ready = True
    wa_link._send_pending()
    [welcome] = phone.inbox("50255551234")
    assert welcome.startswith(whatsapp.WELCOME_TEXT) and wa_link._pending == []
    wa_link._send_pending()
    assert len(phone.sent) == 1

    # Desvinculado desde el teléfono: ese número ya no cuenta como el de Keizo.
    wa_link._state.update(status="off", number=None)
    assert wa_link.paired_number() is None and not whatsapp.is_keizo_number("50255551234")


def test_your_own_number_never_hits_the_attempt_limit(
    user_client: TestClient, verified_site, keizo_whatsapp, on_this_computer
) -> None:
    site_id, _ = verified_site
    for _ in range(8):  # más que el límite de intentos: conectar y quitar tu propio número nunca se frena
        assert ask_code(on_this_computer, site_id, "7777 8888").headers["location"].endswith("?wa=conectado#whatsapp")
        on_this_computer.post("/panel/whatsapp/quitar", data={"site": site_id})
    assert ask_code(user_client, site_id, "5555 1234").headers["location"] == f"/panel/sitios/{site_id}?#whatsapp"


def test_keizo_whatsapp_reads_only_connection_codes_and_answers_in_the_same_chat(
    user_client: TestClient, verified_site, keizo_whatsapp, monkeypatch
) -> None:
    site_id, _ = verified_site
    monkeypatch.setattr(wa_link, "_spawn", lambda work: work())
    client = KeizoClient()
    ask_code(user_client, site_id, "5555 1234")
    text = whatsapp.LINK_TEXT.format(token=owner(site_id).whatsapp_link_token)
    for ignored in (
        fake_message("hola"),  # otra conversación: ni se lee
        fake_message(text, from_me=True),
        fake_message(text, group=True),
        fake_message(text, stamp=int(time.time()) - 3600),  # llegó tarde, al reconectar
    ):
        wa_link.on_message(client, ignored)
    assert client.sent == [] and not whatsapp.connected(owner(site_id))

    # WhatsApp identifica al remitente con un id oculto (LID): se usa su número real
    wa_link.on_message(client, fake_message(text, sender="123456789@lid", alt="50255551234@s.whatsapp.net"))
    [(chat, answer)] = client.sent
    assert chat == "123456789@lid" and answer.startswith(whatsapp.WELCOME_TEXT) and whatsapp.connected(owner(site_id))
    no_alt = fake_message(text, sender="123456789@lid").Info.MessageSource
    assert wa_link._sender_number(client, no_alt) == "50255551234"


# ------------------------------------------- Protección del número (nadie se hace pasar por su dueño)
def scan_connect(client: TestClient, site_id: int, number: str = "5555 1234") -> str:
    """Conecta escaneando el QR: el mensaje con el código sale del WhatsApp de ese número. Devuelve la respuesta."""
    ask_code(client, site_id, number)
    sender = whatsapp.normalize("502", number)
    return whatsapp.handle_link_message(sender, whatsapp.LINK_TEXT.format(token=owner(site_id).whatsapp_link_token)) or ""


def another_account(scan: str = "", number: str = "") -> tuple[int, str]:
    """Otra cuenta de Keizo con una web. scan: conecta ese WhatsApp escaneando su QR; number: ya lo tenía
    conectado. Devuelve (id de la cuenta, su web)."""
    domain = unique_domain("otra")
    with TestClient(app, headers={"user-agent": BROWSER_UA}) as other:
        email = signup(other)
        other.post("/panel/sitios", data={"domain": domain}, follow_redirects=False)
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        if number:
            user.whatsapp_number, user.whatsapp_verified_at = number, utcnow()
            db.commit()
        if scan:
            whatsapp.start_link(db, user, "", scan)
            message = whatsapp.LINK_TEXT.format(token=user.whatsapp_link_token)
            assert (whatsapp.link_message(db, whatsapp.normalize("", scan), message) or "").startswith(whatsapp.WELCOME_TEXT)
        return user.id, domain


def is_connected(user_id: int) -> bool:
    with SessionLocal() as db:
        return whatsapp.connected(db.get(User, user_id))


def test_the_same_number_in_another_account_is_warned_and_its_owner_can_reply_quitar(
    user_client: TestClient, verified_site, keizo_whatsapp
) -> None:
    site_id, domain = verified_site
    assert scan_connect(user_client, site_id).startswith(whatsapp.WELCOME_TEXT)
    first = owner(site_id).id
    assert keizo_whatsapp.inbox("50255551234") == []  # su primera cuenta: sin avisos de más

    # Alguien conecta ese mismo número en otra cuenta: solo pudo hacerlo enviando el mensaje desde ese
    # teléfono, y aun así a su dueño le llega un aviso con las webs de esa otra cuenta.
    second, other_domain = another_account(scan="+50255551234")
    [warning] = keizo_whatsapp.inbox("50255551234")
    assert warning.startswith("🔐 Aviso de seguridad de Keizo") and other_domain in warning and "responde QUITAR" in warning
    assert domain not in warning  # nunca revela las webs de la otra cuenta del número

    # Responde QUITAR: se desconecta de la última cuenta que lo conectó; la suya sigue igual.
    assert whatsapp.handle_link_message("50255551234", " quitar ") == whatsapp.OPT_OUT_DONE.format(domains=other_domain)
    assert not is_connected(second) and is_connected(first)
    assert whatsapp.handle_link_message("50255551234", "QUITAR") == whatsapp.OPT_OUT_DONE.format(domains=domain)
    assert whatsapp.handle_link_message("50255551234", "QUITAR") == whatsapp.OPT_OUT_NONE
    assert not is_connected(first)
    assert whatsapp.handle_link_message("50255551234", "quitar esto ya") is None  # solo la palabra sola


def test_changing_or_removing_the_number_warns_the_previous_one(user_client: TestClient, verified_site, keizo_whatsapp) -> None:
    site_id, _ = verified_site
    scan_connect(user_client, site_id, "5555 1234")
    assert scan_connect(user_client, site_id, "9999 0000").startswith(whatsapp.WELCOME_TEXT)
    assert owner(site_id).whatsapp_number == "50299990000"
    assert keizo_whatsapp.inbox("50255551234") == [whatsapp.SECURITY_REPLACED.format(new="+502 •••• 0000")]

    removed = user_client.post("/panel/whatsapp/quitar", data={"site": site_id}, follow_redirects=False)
    assert removed.headers["location"].endswith("wa=quitado#whatsapp") and not whatsapp.connected(owner(site_id))
    assert keizo_whatsapp.inbox("50299990000") == [whatsapp.SECURITY_REMOVED]
    user_client.post("/panel/whatsapp/quitar", data={"site": site_id})  # ya no estaba: no se avisa dos veces
    assert keizo_whatsapp.inbox("50299990000") == [whatsapp.SECURITY_REMOVED]


def test_one_number_goes_in_three_accounts_at_most(user_client: TestClient, verified_site, keizo_whatsapp) -> None:
    site_id, _ = verified_site
    for _ in range(whatsapp.MAX_ACCOUNTS_PER_NUMBER):
        another_account(number="50255551234")
    assert scan_connect(user_client, site_id) == whatsapp.TOO_MANY_TEXT
    assert not whatsapp.connected(owner(site_id)) and keizo_whatsapp.sent == []
    assert scan_connect(user_client, site_id, "9999 0000").startswith(whatsapp.WELCOME_TEXT)  # otro número sí


def test_with_the_pin_the_same_protections_apply(user_client: TestClient, verified_site, phone) -> None:
    site_id, _ = verified_site
    accounts = [another_account(number="50255551234")[0] for _ in range(whatsapp.MAX_ACCOUNTS_PER_NUMBER)]
    ask_code(user_client, site_id)
    full = user_client.post("/panel/whatsapp/confirmar", data={"site": site_id, "code": CODE}, follow_redirects=False)
    assert full.headers["location"].endswith("wa_error=cuentas#whatsapp") and not whatsapp.connected(owner(site_id))
    assert "Ese número ya está conectado a 3 cuentas de Keizo" in user_client.get(full.headers["location"]).text

    assert whatsapp.handle_link_message("50255551234", "STOP") is not None  # quita la más reciente
    assert sum(is_connected(account) for account in accounts) == 2
    again = user_client.post("/panel/whatsapp/confirmar", data={"site": site_id, "code": CODE}, follow_redirects=False)
    assert again.headers["location"].endswith("wa=conectado#whatsapp")  # ahora sí cabe, y su dueño se entera
    assert phone.inbox("50255551234")[-1].startswith("🔐 Aviso de seguridad de Keizo")


# ------------------------------------------- Web caída / de vuelta (vigilancia 24/7, también sin el agente)
def test_site_down_and_back_alerts_come_from_the_real_24_7_checks(user_client: TestClient, verified_site, phone) -> None:
    site_id, _ = verified_site
    connect(user_client, site_id)
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        assert site is not None
        domain = site.domain
    up = {"ok": True}

    def check(target: str, *, allow_private: bool) -> monitor.CheckResult:
        if target != domain or up["ok"]:
            return monitor.CheckResult(ok=True, status=200, response_ms=120, tls_status="ok")
        return monitor.CheckResult(ok=False, error="no respondió", tls_status="ok")

    def round_() -> list[str]:
        with SessionLocal() as db:  # que le toque revisarse ya
            site = db.get(Site, site_id)
            assert site is not None
            site.monitor_checked_at = None
            db.commit()
        monitor.run_due(SessionLocal, allow_private=True, check=check, limit=10_000)
        return [text for text in phone.inbox("50255551234") if text.startswith(("🔴", "🟢"))]

    assert round_() == []
    up["ok"] = False
    assert round_() == []  # una sola falla todavía no es una caída
    [down] = round_()  # confirmada con la segunda
    assert down.startswith(f"🔴 Tu web {domain} no responde.") and "2 veces seguidas" in down and "no respondió" in down
    assert len(round_()) == 1  # sigue caída: no se repite
    up["ok"] = True
    alerts = round_()
    assert len(alerts) == 2 and alerts[1].startswith(f"🟢 {domain} volvió a estar en línea.") and "Estuvo caída" in alerts[1]
    up["ok"] = False
    round_()
    assert len(round_()) == 2  # se volvió a caer enseguida: un aviso por media hora basta
    assert [m.kind for m in messages(site_id) if m.kind in ("down", "up")] == ["down", "up"]


@pytest.fixture
def sms_app(monkeypatch):
    """La app SMS Gateway simulada (nube o servidor local). use(...) pone sus datos en una copia de la configuración."""
    seen: list[httpx.Request] = []
    good = "Basic " + __import__("base64").b64encode(f"keizo-cel:{GOOD_PASSWORD}".encode()).decode()

    def app(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.headers.get("authorization") != good:
            return httpx.Response(401, json={"message": "Unauthorized"})
        return httpx.Response(202, json={"id": f"sms{len(seen)}", "state": "Pending"})

    def use(user: str = "keizo-cel", password: str = GOOD_PASSWORD, url: str | None = None) -> None:
        running = dataclasses.replace(config.settings, sms_gateway_user=user, sms_gateway_password=password, sms_gateway_url=url)
        monkeypatch.setattr(config, "settings", running)

    monkeypatch.setattr(sms, "_transport", httpx.MockTransport(app))
    return use, seen


def test_sms_from_an_android_through_the_cloud(sms_app) -> None:
    use, seen = sms_app
    use()
    assert sms.configured() and sms.send("50233376793", "Keizo: 123456 es tu código") == "sms1"
    sent = seen[-1]
    assert sent.method == "POST" and str(sent.url) == "https://api.sms-gate.app/3rdparty/v1/messages"
    assert json.loads(sent.content) == {"textMessage": {"text": "Keizo: 123456 es tu código"}, "phoneNumbers": ["+50233376793"]}


def test_sms_through_the_local_server_on_the_same_wifi(sms_app) -> None:
    use, seen = sms_app
    use(url="http://192.168.1.5:8080/")
    sms.send("50233376793", "hola")
    assert str(seen[-1].url) == "http://192.168.1.5:8080/message"


def test_sms_problems_are_reported_and_nothing_is_sent_without_keys(sms_app, monkeypatch) -> None:
    use, seen = sms_app
    use(user="", password="")
    with pytest.raises(sms.SmsError):
        sms.send("50233376793", "hola")  # sin datos, nunca se intenta enviar
    assert seen == []
    use(password="otra-clave")
    with pytest.raises(sms.SmsError, match="rechazó"):
        sms.send("50233376793", "hola")
    use()
    monkeypatch.setattr(sms, "_transport", httpx.MockTransport(lambda request: (_ for _ in ()).throw(httpx.ConnectError("x"))))
    with pytest.raises(sms.SmsError, match="sin conexión"):
        sms.send("50233376793", "hola")


@pytest.fixture
def meta_setup(tmp_path, monkeypatch):
    """La API de Meta simulada y un .env temporal, con una copia de la configuración (nunca la real)."""
    env = tmp_path / ".env"
    env.write_text("PAYPAL_CLIENT_ID=se-queda\nWHATSAPP_TOKEN=viejo\n", encoding="utf-8")
    running = dataclasses.replace(config.settings)
    monkeypatch.setattr(config, "settings", running)
    monkeypatch.setattr(config, "ENV_FILE", env)
    monkeypatch.setattr(config, "_env_seen", [0.0])
    monkeypatch.setattr(config, "_FROM_OUTSIDE", frozenset())
    seen: list[httpx.Request] = []
    behavior: dict[str, int] = {}

    def api(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.path.rsplit("/", 2)
        if request.headers["authorization"] != f"Bearer {GOOD_TOKEN}":
            return meta_error(190, "Error validating access token: Session has expired")
        if path[-1] == "1234567890":
            return httpx.Response(200, json={"display_phone_number": "+1 555-0100", "verified_name": "Test Number"})
        if path[-1] == "message_templates" and path[-2] != "9876543210":
            return meta_error(100, "Unsupported get request")
        if path[-1] == "message_templates" and request.method == "GET":
            return httpx.Response(200, json={"data": [{"name": "kaizo_codigo", "language": "es", "status": "APPROVED"}]})
        if path[-1] == "message_templates":
            return httpx.Response(200, json={"id": "1", "status": behavior.get("status", "PENDING")})
        return meta_error(100, "Unsupported get request")

    monkeypatch.setattr(wa_setup, "_transport", httpx.MockTransport(api))
    return env, running, seen


def test_the_setup_checks_with_meta_creates_the_messages_and_saves_without_restarting(meta_setup, caplog) -> None:
    env, running, seen = meta_setup
    result = wa_setup.configure(f"  {GOOD_TOKEN}\n", "1234 5678 90", "9876543210")
    assert result.number == "+1 555-0100" and result.code_ready
    assert result.templates == {"code": "APPROVED", "attack": "PENDING", "clear": "PENDING"}
    created = [json.loads(r.content)["name"] for r in seen if r.method == "POST"]
    assert created == ["kaizo_ataque_en_curso", "kaizo_amenaza_neutralizada"]  # la del código ya existía
    saved = env.read_text(encoding="utf-8")
    assert "PAYPAL_CLIENT_ID=se-queda" in saved and "viejo" not in saved  # lo demás del .env no se toca
    assert f"WHATSAPP_TOKEN={GOOD_TOKEN}" in saved and "WHATSAPP_BUSINESS_ACCOUNT_ID=9876543210" in saved
    assert running.whatsapp_live and running.whatsapp_phone_number_id == "1234567890"  # sin reiniciar Keizo
    assert GOOD_TOKEN not in caplog.text


@pytest.mark.parametrize(
    ("token", "phone_id", "waba_id", "field", "words"),
    [
        ("EAAG" + "v" * 40, "1234567890", "9876543210", "token", "Meta no aceptó el token"),
        (GOOD_TOKEN, "1111111111", "9876543210", "phone_id", "identificador del número de teléfono no es correcto"),
        (GOOD_TOKEN, "1234567890", "1111111111", "waba_id", "identificador de la cuenta de WhatsApp Business no es correcto"),
        ("corto", "1234567890", "9876543210", "token", "no parece completo"),
        (GOOD_TOKEN, "", "9876543210", "phone_id", "Falta el identificador del número"),
    ],
)
def test_setup_mistakes_are_explained_and_nothing_is_saved(meta_setup, token, phone_id, waba_id, field, words) -> None:
    env, running, _ = meta_setup
    with pytest.raises(wa_setup.SetupError) as error:
        wa_setup.configure(token, phone_id, waba_id)
    assert error.value.field == field and words in str(error.value)
    assert "WHATSAPP_TOKEN=viejo" in env.read_text(encoding="utf-8") and not running.whatsapp_live


def test_whatsapp_set_up_while_keizo_is_on_works_without_restarting(tmp_path, monkeypatch) -> None:
    env = tmp_path / ".env"
    env.write_text("APP_NAME=Keizo\n", encoding="utf-8")
    running = dataclasses.replace(config.settings)
    monkeypatch.setattr(config, "settings", running)
    monkeypatch.setattr(config, "ENV_FILE", env)
    monkeypatch.setattr(config, "_env_seen", [config._env_mtime()])
    monkeypatch.setattr(config, "_FROM_OUTSIDE", frozenset())  # en tu computadora todo viene del .env
    config.refresh_whatsapp()
    assert not running.whatsapp_live

    env.write_text(
        "APP_NAME=Keizo\nWHATSAPP_TOKEN=EAAG-nuevo\nWHATSAPP_PHONE_NUMBER_ID=1234567890\n"
        f"SMS_GATEWAY_USER=keizo-cel\nSMS_GATEWAY_PASSWORD={GOOD_PASSWORD}\n",
        encoding="utf-8",
    )
    os.utime(env, (time.time() + 5, time.time() + 5))  # los datos se guardaron en .env con Keizo encendido
    config.refresh_whatsapp()
    assert running.whatsapp_live and running.whatsapp_token == "EAAG-nuevo" and sms.configured()

    monkeypatch.setattr(config, "_FROM_OUTSIDE", frozenset({"WHATSAPP_TOKEN", "WHATSAPP_PHONE_NUMBER_ID"}))
    env.write_text("WHATSAPP_TOKEN=otro\nWHATSAPP_PHONE_NUMBER_ID=999\n", encoding="utf-8")
    os.utime(env, (time.time() + 10, time.time() + 10))
    config.refresh_whatsapp()
    assert running.whatsapp_token == "EAAG-nuevo"  # lo que viene de afuera (Render, pruebas) nunca se reemplaza


def test_a_failed_delivery_is_reported_and_no_code_is_waiting(user_client: TestClient, verified_site, monkeypatch) -> None:
    site_id, _ = verified_site

    def broken(to: str, text: str) -> str:
        raise wa_link.LinkError("sin conexión")

    monkeypatch.setattr(wa_link, "send_text", broken)
    response = ask_code(user_client, site_id)
    assert response.headers["location"].endswith("wa_error=envio#whatsapp")
    assert owner(site_id).whatsapp_pending is None


def test_guessing_the_code_is_stopped(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    ask_code(user_client, site_id)
    for _ in range(whatsapp.CODE_ATTEMPTS):
        user_client.post("/panel/whatsapp/confirmar", data={"site": site_id, "code": "999999"})
    blocked = user_client.post("/panel/whatsapp/confirmar", data={"site": site_id, "code": CODE}, follow_redirects=False)
    assert blocked.headers["location"].endswith("wa_error=intentos#whatsapp")
    assert not whatsapp.connected(owner(site_id))


def test_an_expired_code_does_not_work(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    ask_code(user_client, site_id)
    with SessionLocal() as db:
        user = db.get(User, owner(site_id).id)
        assert user is not None
        user.whatsapp_code_expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    expired = user_client.post("/panel/whatsapp/confirmar", data={"site": site_id, "code": CODE}, follow_redirects=False)
    assert expired.headers["location"].endswith("wa_error=vencido#whatsapp")


def test_errors_travel_as_codes_never_as_free_text(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    page = user_client.get(f"/panel/sitios/{site_id}?wa_error=<script>alert(1)</script>").text
    assert "<script>alert(1)" not in page
    bad = ask_code(user_client, site_id, "12")
    assert bad.headers["location"].endswith("wa_error=numero#whatsapp")
    assert "Ese número no parece válido" in user_client.get(bad.headers["location"]).text


def test_actions_never_return_to_someone_elses_site(verified_site) -> None:
    site_id, _ = verified_site
    with TestClient(app, headers={"user-agent": BROWSER_UA}) as other:
        signup(other)
        response = other.post("/panel/whatsapp/quitar", data={"site": site_id}, follow_redirects=False)
    assert response.headers["location"] == "/panel"


def test_pause_resume_and_remove(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    connect(user_client, site_id)
    user_client.post("/panel/whatsapp/pausar", data={"site": site_id, "paused": "1"})
    assert owner(site_id).whatsapp_paused
    assert "WhatsApp en pausa" in user_client.get(f"/panel/sitios/{site_id}").text
    user_client.post("/panel/whatsapp/pausar", data={"site": site_id, "paused": "0"})
    assert not owner(site_id).whatsapp_paused
    user_client.post("/panel/whatsapp/quitar", data={"site": site_id})
    assert not whatsapp.connected(owner(site_id)) and owner(site_id).whatsapp_number is None
    assert "Recibe los ataques en tu WhatsApp" in user_client.get(f"/panel/sitios/{site_id}").text  # vuelve la tarjeta


def test_numbers_confirmed_with_the_code_on_screen_are_confirmed_again(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    connect(user_client, site_id)
    with SessionLocal() as db:  # como quedó un número de la versión de prueba (código en pantalla)
        user = db.get(User, owner(site_id).id)
        assert user is not None
        user.whatsapp_test_only = True
        db.commit()
    assert not whatsapp.connected(owner(site_id))
    page = user_client.get(f"/panel/sitios/{site_id}").text
    assert "Confirma tu número una vez más" in page and 'value="5555 1234"' in page
    key = create_key(user_client, site_id)
    send(user_client, key, attack("evtwa00080"))
    assert messages(site_id, "attack") == []  # no recibe avisos hasta confirmarlo de verdad


# ------------------------------------------------------------------ Avisos
def test_a_real_attack_sends_one_alert_with_what_kaizo_is_doing(user_client: TestClient, verified_site, phone) -> None:
    site_id, domain = verified_site
    connect(user_client, site_id)
    key = create_key(user_client, site_id)
    banning = attack("evtwa00002")
    banning["rules"] = ["sqli-tautology", "ip-ban-900s"]
    send(user_client, key, attack("evtwa00001"), banning)

    [alert] = messages(site_id, "attack")
    assert alert.status == "sent" and alert.to_number == "50255551234" and alert.client_ip == "203.0.113.9"
    assert f"Keizo está defendiendo {domain} en este momento." in alert.text
    assert "Ataque: Inyección SQL (Crítico)" in alert.text and "Atacante: 203.0.113.9" in alert.text
    assert "2 intentos rechazados" in alert.text and "Su IP quedó bloqueada 15 min" in alert.text
    assert f"https://kaizo.test/panel/sitios/{site_id}#en-vivo" in alert.text
    assert phone.inbox("50255551234")[-1] == alert.text  # llegó al teléfono

    send(user_client, key, attack("evtwa00003"))  # el mismo combate sigue: no se repite el aviso
    assert len(messages(site_id, "attack")) == 1

    data = poll(user_client, site_id, {"a": 0, "c": 0})
    assert data["engagements"][0]["notified"] == "sent"  # la consola de defensa dice "Te avisamos por WhatsApp"
    assert data["whatsapp"]["id"] == alert.id
    assert live_data(user_client.get(f"/panel/sitios/{site_id}").text)["whatsapp"]["id"] == alert.id


def test_no_alerts_without_a_confirmed_number_or_while_paused(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    key = create_key(user_client, site_id)
    send(user_client, key, attack("evtwa00010", ip="198.51.100.10"))
    assert messages(site_id, "attack") == []

    connect(user_client, site_id)
    user_client.post("/panel/whatsapp/pausar", data={"site": site_id, "paused": "1"})
    send(user_client, key, attack("evtwa00011", ip="198.51.100.11"))
    assert messages(site_id, "attack") == []


def test_a_second_attacker_soon_after_does_not_flood_the_phone(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    connect(user_client, site_id)
    key = create_key(user_client, site_id)
    send(user_client, key, attack("evtwa00020", ip="198.51.100.20"))
    send(user_client, key, attack("evtwa00021", "xss", ip="198.51.100.21"))
    assert len(messages(site_id, "attack")) == 1


def test_when_the_attacker_gives_up_the_owner_hears_it_was_neutralized(user_client: TestClient, verified_site, phone) -> None:
    site_id, domain = verified_site
    connect(user_client, site_id)
    key = create_key(user_client, site_id)
    send(user_client, key, *(attack(f"evtwa0003{n}", "traversal") for n in range(3)))
    with SessionLocal() as db:
        assert whatsapp.follow_up(db, utcnow(), site_id) == 0  # sigue atacando: todavía no
        later = utcnow() + timedelta(seconds=whatsapp.live.RETREAT_SECONDS + 5)
        assert whatsapp.follow_up(db, later, site_id) == 1
        assert whatsapp.follow_up(db, later, site_id) == 0  # una sola vez
    [clear] = messages(site_id, "clear")
    assert f"Amenaza neutralizada en {domain}." in clear.text and "Ataque: Robo de archivos (Crítico)" in clear.text
    assert "3 intentos bloqueados en menos de 1 min. Ningún intento llegó a tu web." in clear.text
    assert phone.inbox("50255551234")[-1] == clear.text
    assert poll(user_client, site_id, {"a": 0, "c": 0})["whatsapp"]["kind"] == "clear"


def test_monitor_mode_is_never_called_neutralized(user_client: TestClient, verified_site) -> None:
    site_id, _ = verified_site
    connect(user_client, site_id)
    key = create_key(user_client, site_id)
    seen = attack("evtwa00040")
    seen["action"], seen["status"] = "monitor", 200
    send(user_client, key, seen)
    [alert] = messages(site_id, "attack")
    assert "Modo monitor: se registró pero no se bloqueó" in alert.text
    with SessionLocal() as db:
        assert whatsapp.follow_up(db, utcnow() + timedelta(minutes=5), site_id) == 0
    assert messages(site_id, "clear") == []


def test_the_daily_limit_protects_the_whatsapp_number(user_client: TestClient, verified_site, monkeypatch) -> None:
    site_id, _ = verified_site
    connect(user_client, site_id)
    monkeypatch.setattr(whatsapp, "settings", dataclasses.replace(whatsapp.settings, whatsapp_daily_limit=0))
    key = create_key(user_client, site_id)
    send(user_client, key, attack("evtwa00050", ip="198.51.100.50"))
    assert messages(site_id, "attack") == []


def test_alerts_never_slow_down_the_agent(user_client: TestClient, verified_site, monkeypatch) -> None:
    site_id, _ = verified_site
    connect(user_client, site_id)
    monkeypatch.setattr(whatsapp, "alert_attacks", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("caído")))
    key = create_key(user_client, site_id)
    started = time.monotonic()
    send(user_client, key, attack("evtwa00070"))  # aunque el aviso falle, el reporte del agente se acepta
    assert time.monotonic() - started < 5


# ------------------------------------- API oficial de Meta (simulada; tiene prioridad)
def go_live(monkeypatch, api) -> None:
    """WhatsApp Business (Meta) conectado, con su API simulada por api(request)."""
    live_settings = dataclasses.replace(whatsapp.settings, whatsapp_token="t", whatsapp_phone_number_id="1234567890")
    monkeypatch.setattr(whatsapp, "settings", live_settings)
    monkeypatch.setattr(whatsapp, "_transport", httpx.MockTransport(api))


def meta_error(code: int, message: str) -> httpx.Response:
    return httpx.Response(400, json={"error": {"code": code, "message": message}})


def test_messages_go_to_the_official_whatsapp_api(user_client: TestClient, verified_site, monkeypatch, phone) -> None:
    site_id, _ = verified_site
    sent: list[httpx.Request] = []

    def api(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"messages": [{"id": f"wamid.{len(sent)}"}]})

    go_live(monkeypatch, api)
    assert whatsapp.provider() == "meta"
    connect(user_client, site_id)
    assert phone.sent == []  # con Meta configurado, el WhatsApp vinculado no se usa
    code_request = sent[0]
    assert code_request.url == "https://graph.facebook.com/v23.0/1234567890/messages"
    assert code_request.headers["authorization"] == "Bearer t"
    body = json.loads(code_request.content)
    assert body["to"] == "50255551234" and body["template"]["name"] == "kaizo_codigo"
    assert body["template"]["components"][0]["parameters"] == [{"type": "text", "text": CODE}]
    assert body["template"]["components"][1]["sub_type"] == "url"  # botón "Copiar código"

    key = create_key(user_client, site_id)
    send(user_client, key, attack("evtwa00060"))
    alert = json.loads(sent[-1].content)
    assert alert["template"]["name"] == "kaizo_ataque_en_curso"
    params = [p["text"] for p in alert["template"]["components"][0]["parameters"]]
    assert len(params) == 5 and params[1] == "Inyección SQL (Crítico)" and all("\n" not in p for p in params)
    [saved] = messages(site_id, "attack")
    assert saved.status == "sent" and saved.provider_id == "wamid.2"


def test_while_meta_reviews_the_template_the_code_goes_as_plain_text(user_client: TestClient, verified_site, monkeypatch) -> None:
    site_id, _ = verified_site
    bodies: list[dict] = []

    def api(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        bodies.append(body)
        if body["type"] == "template":
            return meta_error(132001, "Template name does not exist in the translation")
        return httpx.Response(200, json={"messages": [{"id": "wamid.text"}]})

    go_live(monkeypatch, api)
    connect(user_client, site_id)  # el código llegó como texto y sirvió
    assert [b["type"] for b in bodies] == ["template", "text"]
    assert bodies[1]["text"]["body"].startswith(f"*{CODE}* es tu código para conectar tu WhatsApp a Keizo")
    assert whatsapp.connected(owner(site_id))


def test_meta_errors_are_explained_in_plain_words(user_client: TestClient, verified_site, monkeypatch) -> None:
    site_id, _ = verified_site
    go_live(monkeypatch, lambda request: meta_error(131030, "Recipient phone number not in allowed list"))
    response = ask_code(user_client, site_id)
    assert response.headers["location"].endswith("wa_error=no_autorizado#whatsapp")
    assert "este número no está autorizado" in user_client.get(response.headers["location"]).text

    # Sin plantilla aprobada y sin que la persona haya escrito en 24 h: se le dice cómo destrabarlo.
    go_live(monkeypatch, lambda request: meta_error(132001 if b'"template"' in request.content else 131047, "x"))
    response = ask_code(user_client, site_id, "5555 9876")
    assert response.headers["location"].endswith("wa_error=plantilla#whatsapp")


def load_setup():
    """scripts/whatsapp_setup.py (configurar por consola)."""
    import importlib.util
    import pathlib

    path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "whatsapp_setup.py"
    spec = importlib.util.spec_from_file_location("whatsapp_setup", path)
    assert spec and spec.loader
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    return setup


def test_setup_asks_again_when_meta_rejects_the_token_and_never_shows_it(tmp_path, monkeypatch, capsys) -> None:
    setup = load_setup()
    monkeypatch.setattr(setup, "ENV_FILE", tmp_path / ".env")
    for key in ("WHATSAPP_TOKEN", "WHATSAPP_PHONE_NUMBER_ID"):
        monkeypatch.setenv(key, "")
    answers = iter(["n", "", "1234567890"])  # no abrir el navegador · Enter · el identificador del número
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    tokens = iter(["EAAG-vencido", "EAAG-bueno"])
    monkeypatch.setattr(setup.getpass, "getpass", lambda *_: next(tokens))

    def call(self, method: str, path: str, **kwargs) -> dict:
        if self.client.headers["Authorization"] == "Bearer EAAG-vencido":
            raise setup.MetaError("Session has expired (código 190)", 190)
        return {"display_phone_number": "+1 555-0100", "verified_name": "Test Number"}

    monkeypatch.setattr(setup.Meta, "call", call)
    _, token, phone_id = setup.connect()
    assert token == "EAAG-bueno" and phone_id == "1234567890"
    saved = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "WHATSAPP_TOKEN=EAAG-bueno" in saved and "vencido" not in saved
    shown = capsys.readouterr().out
    assert "EAAG" not in shown and "Conectado ✓" in shown and "Meta no aceptó el token" in shown


def test_setup_from_start_to_finish_creates_the_messages_and_sends_a_test(tmp_path, monkeypatch, capsys) -> None:
    setup = load_setup()
    monkeypatch.setattr(setup, "ENV_FILE", tmp_path / ".env")
    for key in ("WHATSAPP_TOKEN", "WHATSAPP_PHONE_NUMBER_ID", "WHATSAPP_BUSINESS_ACCOUNT_ID"):
        monkeypatch.setenv(key, "")
    answers = iter(["s", "", "1234567890", "9876543210", "+502 3337 6793"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    monkeypatch.setattr(setup.getpass, "getpass", lambda *_: "EAAG-bueno")
    opened: list[str] = []
    monkeypatch.setattr(setup.webbrowser, "open", opened.append)
    calls: list[tuple[str, str, dict]] = []

    def call(self, method: str, path: str, **kwargs) -> dict:
        calls.append((method, path, kwargs.get("json") or {}))
        if path == "1234567890":
            return {"display_phone_number": "+1 555-0100", "verified_name": "Test Number"}
        if path == "9876543210/message_templates" and method == "GET":
            return {"data": [{"name": "kaizo_codigo", "language": "es", "status": "APPROVED"}]}
        if path == "9876543210/message_templates":
            return {"status": "PENDING"}
        return {"messages": [{"id": "wamid.1"}]}

    monkeypatch.setattr(setup.Meta, "call", call)
    assert setup.setup() == 0
    created = [body["name"] for method, path, body in calls if method == "POST" and path.endswith("/message_templates")]
    assert created == ["kaizo_ataque_en_curso", "kaizo_amenaza_neutralizada"]  # la del código ya existía
    [(_, _, hello)] = [c for c in calls if c[1] == "1234567890/messages"]
    assert hello["to"] == "50233376793" and hello["template"]["name"] == "hello_world"
    assert opened == [setup.META_APPS]
    saved = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "WHATSAPP_BUSINESS_ACCOUNT_ID=9876543210" in saved and "WHATSAPP_PHONE_NUMBER_ID=1234567890" in saved
    shown = capsys.readouterr().out
    assert "EAAG" not in shown and "¡Listo!" in shown and "Enviado ✓" in shown and "escribe «hola»" not in shown


def test_templates_follow_meta_rules() -> None:
    for text in whatsapp.TEMPLATES.values():  # Meta rechaza plantillas que empiezan o terminan con un dato
        assert not text.startswith("{{") and not text.rstrip().endswith("}}")
    setup = load_setup()
    for kind in ("attack", "clear"):
        payload = setup.template_payload(kind)
        [body] = payload["components"]
        assert payload["category"] == "UTILITY" and body["text"].count("{{") == len(body["example"]["body_text"][0]) == 5
    code = setup.template_payload("code")
    assert code["category"] == "AUTHENTICATION" and code["name"] == "kaizo_codigo"


# ------------------------------------------------ WhatsApp de Keizo, en el panel del dueño
def test_after_unlinking_from_the_phone_keizo_asks_for_a_new_qr(monkeypatch) -> None:
    """Si quitan el WhatsApp de Keizo desde el teléfono (Dispositivos vinculados), esa conexión queda muerta: al
    volver a conectar se cierra y se pide un QR nuevo (antes se quedaba en «Preparando el código…»)."""
    import neonize.client

    class Events:
        def qr(self, handler) -> None: ...

        def __call__(self, kind):
            return lambda handler: handler

    class FakeClient:
        def __init__(self, *_args, **kwargs) -> None:
            self.event = Events()
            self.props = kwargs.get("props")

    class RunNow:  # los hilos de la conexión, aquí al instante
        def __init__(self, target, args=(), **_kwargs) -> None:
            self.target, self.args = target, args

        def start(self) -> None:
            self.target(*self.args)

    started: list[object] = []
    closed: list[object] = []
    monkeypatch.setattr(wa_link, "settings", dataclasses.replace(wa_link.settings, whatsapp_link_enabled=True))
    monkeypatch.setattr(wa_link, "installed", lambda: True)
    monkeypatch.setattr(neonize.client, "NewClient", FakeClient)
    monkeypatch.setattr(wa_link.threading, "Thread", RunNow)
    monkeypatch.setattr(wa_link, "_run", started.append)
    monkeypatch.setattr(wa_link, "_close", closed.append)
    for key in ("status", "qr", "qr_at", "seen", "number", "error"):  # se restaura al terminar la prueba
        monkeypatch.setitem(wa_link._state, key, wa_link._state[key])

    dead = object()
    monkeypatch.setattr(wa_link, "_client", dead)
    wa_link._state.update(status="off", qr=None, number=None, error="El WhatsApp se desvinculó desde el teléfono.")
    wa_link.start()
    assert closed == [dead] and isinstance(wa_link._client, FakeClient) and started == [wa_link._client]
    assert wa_link._state["status"] == "starting" and wa_link._state["error"] is None  # ya viene el QR nuevo
    props = wa_link._client.props  # se vincula como «Keizo» y sin copiar chats viejos: el teléfono termina en segundos
    assert props.os == "Keizo" and props.requireFullSync is False and props.historySyncConfig.fullSyncDaysLimit == 1

    for alive in ("starting", "qr", "on"):  # una conexión que sirve nunca se reemplaza
        wa_link._state.update(status=alive, seen=time.time())
        wa_link.start()
    assert len(started) == 1 and closed == [dead]


def test_the_owner_panel_sets_up_whatsapp_without_qr_and_qr_only_if_asked(browser: TestClient, monkeypatch, phone) -> None:
    phone.ready = False
    started: list[bool] = []
    monkeypatch.setattr(wa_link, "settings", dataclasses.replace(wa_link.settings, whatsapp_link_enabled=True))
    monkeypatch.setattr(wa_link, "installed", lambda: True)
    for key in ("status", "qr", "qr_at", "seen", "number", "error"):  # se restaura al terminar la prueba
        monkeypatch.setitem(wa_link._state, key, wa_link._state[key])

    def fake_start() -> None:
        started.append(True)
        wa_link._state.update(status="starting", qr=None, seen=time.time(), error=None)

    monkeypatch.setattr(wa_link, "start", fake_start)
    page = browser.get("/admin", auth=ADMIN).text
    assert started == [] and "data-wa-qr" not in page  # abrir el panel nunca muestra un QR
    assert "WhatsApp de Keizo" in page and "nunca se muestra en pantalla" in page and "Vincular WhatsApp" in page
    response = browser.post("/admin/whatsapp/vincular", auth=ADMIN, follow_redirects=False)
    assert response.headers["location"] == "/admin#whatsapp" and started == [True]  # solo si lo pides
    page = browser.get("/admin", auth=ADMIN).text
    assert "Preparando el código" in page and "usa un número solo para Keizo" in page and started == [True]

    now = time.time()
    wa_link._state.update(status="qr", qr="2@abc,def,ghi", qr_at=now, seen=now)
    monkeypatch.setattr(wa_link, "qr_svg", lambda: '<svg xmlns="http://www.w3.org/2000/svg"></svg>')
    page = browser.get("/admin", auth=ADMIN).text
    assert "Dispositivos vinculados" in page and "data-wa-qr" in page
    state = browser.get("/admin/whatsapp/estado", auth=ADMIN)
    assert state.json()["status"] == "qr" and state.json()["qr"] is True and state.headers["cache-control"] == "no-store"
    qr = browser.get("/admin/whatsapp/qr.svg", auth=ADMIN)
    assert qr.status_code == 200 and qr.headers["content-type"].startswith("image/svg+xml")

    wa_link._state.update(seen=time.time() - wa_link.STALE_AFTER - 1)  # nadie lo escaneó y WhatsApp dejó de renovarlo
    assert browser.get("/admin/whatsapp/estado", auth=ADMIN).json()["status"] == "off"  # la página se recarga sola…
    page = browser.get("/admin", auth=ADMIN).text
    assert started == [True] and "data-wa-qr" not in page  # …y no vuelve a pedir otro QR por su cuenta

    wa_link._state.update(status="error", error="Se cortó la conexión con WhatsApp: sin internet")
    page = browser.get("/admin", auth=ADMIN).text
    assert "sin internet" in page and 'action="/admin/whatsapp/vincular"' in page and started == [True]

    phone.ready = True
    wa_link._state.update(status="on", number="50233334444", error=None)
    page = browser.get("/admin", auth=ADMIN).text
    assert "Vinculado" in page and "+502 3333 4444" in page and 'action="/admin/whatsapp/desvincular"' in page
    assert started == [True]


def test_an_old_connection_never_overwrites_the_new_one(monkeypatch) -> None:
    current, closing = object(), object()
    monkeypatch.setattr(wa_link, "_client", current)
    monkeypatch.setitem(wa_link._state, "status", "qr")
    wa_link._set_for(closing, status="off", qr=None)  # la conexión anterior, al cerrarse
    assert wa_link._state["status"] == "qr"
    wa_link._set_for(current, status="on")
    assert wa_link._state["status"] == "on"


def test_only_the_owner_sees_or_changes_kaizos_whatsapp(browser: TestClient, monkeypatch) -> None:
    unlinked: list[bool] = []
    monkeypatch.setattr(wa_link, "unlink", lambda: unlinked.append(True))
    monkeypatch.setitem(wa_link._state, "qr", "2@secreto")
    assert browser.get("/admin/whatsapp/estado").status_code == 401
    assert browser.get("/admin/whatsapp/qr.svg").status_code == 401  # el QR da acceso a enviar como ese número
    browser.post("/admin/whatsapp/desvincular", follow_redirects=False)
    assert unlinked == []


def test_the_linked_whatsapp_never_starts_in_tests_and_fails_safely() -> None:
    assert not wa_link.settings.whatsapp_link_enabled
    wa_link.start()  # apagado por la configuración de pruebas: nunca se conecta a un WhatsApp de verdad
    assert wa_link._client is None and wa_link.status()["enabled"] is False
    assert wa_link.qr_svg() is None  # sin QR pendiente, no hay nada que mostrar
    with pytest.raises(wa_link.LinkError):  # sin WhatsApp vinculado, el envío falla con un error claro
        REAL_SEND_TEXT("50255551234", "hola")
