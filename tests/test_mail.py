"""Correo por el script de Google: conectar en /admin, verificar al cliente con un código y avisar."""

from __future__ import annotations

import json
import re
from datetime import timedelta

import httpx
import pytest

from app.db import SessionLocal
from app.models import User
from app.services import email_alerts, mail_config, mailer

URL = "https://script.google.com/macros/s/" + "A" * 40 + "/exec"
ADMIN = ("admin", "clave-de-prueba")


@pytest.fixture
def google(monkeypatch):
    """Un Google simulado: responde con redirección, como el real."""
    state = {"sent": [], "html": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=state["reply"])
        if state["html"]:
            return httpx.Response(200, text="<html>Inicia sesión</html>")
        data = json.loads(request.content)
        ok = data["token"] == mail_config.get()["script_token"]
        if ok:
            state["sent"].append(data)
        state["reply"] = {"ok": True} if ok else {"ok": False, "error": "clave incorrecta"}
        return httpx.Response(302, headers={"location": "https://script.googleusercontent.com/macros/echo"})

    monkeypatch.setattr(mailer, "_transport", httpx.MockTransport(handler))
    yield state
    with SessionLocal() as db:
        mail_config.clear(db)


def connect(client, url=URL):
    data = {"sender": "keizo@example.com", "script_url": url}
    return client.post("/admin/correo", data=data, auth=ADMIN, follow_redirects=False)


def test_admin_requires_login_and_google_url(browser, google):
    data = {"sender": "a@example.com", "script_url": URL}
    browser.post("/admin/correo", data=data, follow_redirects=False)
    assert not mailer.available()
    for bad in ("http://127.0.0.1/exec", URL + "?x=1", "https://script.google.com.evil.com/macros/s/" + "A" * 40 + "/exec"):
        assert "Ese enlace no es" in connect(browser, bad).text
    assert not google["sent"] and not mailer.available()


def test_only_saved_when_the_test_email_goes_out(browser, google):
    page = browser.get("/admin", auth=ADMIN)
    assert page.status_code == 200 and "function doPost" in page.text
    google["html"] = True
    assert "Cualquier persona" in connect(browser).text
    assert browser.get("/health").json()["mail"] is False
    google["html"] = False
    assert connect(browser).status_code == 303
    assert browser.get("/health").json()["mail"] is True
    page = browser.get("/admin?correo=conectado", auth=ADMIN).text
    assert "keizo@example.com" in page and "function doPost" not in page


def test_smtp_does_not_count_on_free_render(monkeypatch):
    monkeypatch.setattr(type(mail_config.settings), "mail_enabled", property(lambda self: True))
    monkeypatch.delenv("RENDER", raising=False)
    assert mail_config.smtp_ready()
    monkeypatch.setenv("RENDER", "true")
    assert not mail_config.smtp_ready()


def test_client_verifies_with_pin_and_gets_alerts(verified_site, user_client, google, monkeypatch):
    site_id, _ = verified_site
    page = f"/panel/sitios/{site_id}"
    assert "Avisos por correo" not in user_client.get(page).text
    connect(user_client)
    assert "Verificar y recibir avisos" in user_client.get(page).text

    done = user_client.post("/panel/correo/verificar", data={"site": site_id})
    assert "Verificar y conectar" in done.text
    first = re.search(r"\b(\d{6})\b", google["sent"][-1]["text"]).group(1)
    assert "Reenviar PIN" in done.text
    count = len(google["sent"])
    assert "Espera unos segundos" in user_client.post("/panel/correo/reenviar", data={"site": site_id}).text
    assert len(google["sent"]) == count  # demasiado pronto: no sale otro correo
    monkeypatch.setattr(email_alerts, "RESEND_AFTER", timedelta(0))
    monkeypatch.setattr(email_alerts, "_code", lambda: "123123" if first != "123123" else "321321")
    assert "PIN nuevo" in user_client.post("/panel/correo/reenviar", data={"site": site_id}).text
    assert "no es correcto" in user_client.post("/panel/correo/confirmar", data={"site": site_id, "code": first}).text
    code = re.search(r"\b(\d{6})\b", google["sent"][-1]["text"]).group(1)
    email = google["sent"][-1]["to"]
    wrong = "000000" if code != "000000" else "111111"
    assert "no es correcto" in user_client.post("/panel/correo/confirmar", data={"site": site_id, "code": wrong}).text
    done = user_client.post("/panel/correo/confirmar", data={"site": site_id, "code": code})
    assert "data-mail-done" in done.text and "Tus avisos llegarán a este correo" in done.text
    assert google["sent"][-1]["subject"] == email_alerts.WELCOME_SUBJECT
    later = user_client.get(page).text  # al volver a entrar, la tarjeta ya no está
    assert 'id="correo"' not in later and "Cambiar o pausar" in later
    settings_page = user_client.get(page + "?correo=ajustes").text
    assert "Pausar avisos" in settings_page and "tu correo de registro" in settings_page
    paused = user_client.post("/panel/correo/pausar", data={"site": site_id, "paused": "1"}).text
    assert "Reanudar avisos" in paused and "Reanudar avisos" in user_client.get(page).text
    user_client.post("/panel/correo/pausar", data={"site": site_id, "paused": "0"})

    with SessionLocal() as db:
        user = db.query(User).filter(User.email == email).one()
        assert email_alerts.send_alert(user, "Asunto", "Texto", level="alert")
    assert google["sent"][-1]["to"] == email and google["sent"][-1]["subject"] == "Asunto"
