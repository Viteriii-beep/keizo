"""Cuentas: registro, inicio de sesión, cierre y protección de páginas privadas."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db import SessionLocal
from app.models import User, UserSession
from app.security import hash_password, hash_token, new_api_key, verify_password

from .conftest import signup, unique_email


def test_signup_logs_in_and_redirects_to_panel(browser: TestClient) -> None:
    email = signup(browser)
    panel = browser.get("/panel")
    assert panel.status_code == 200
    assert "Mis sitios" in panel.text and email in panel.text


def test_password_is_stored_hashed(browser: TestClient) -> None:
    email = signup(browser, password="frase-muy-secreta-42")
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
    assert user is not None
    assert "frase-muy-secreta-42" not in user.password_hash
    assert user.password_hash.startswith("scrypt$")


def test_session_token_is_stored_hashed(browser: TestClient) -> None:
    signup(browser)
    token = browser.cookies.get("kz_session")
    assert token
    with SessionLocal() as db:
        stored = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
        raw = db.scalar(select(UserSession).where(UserSession.token_hash == token))
    assert stored is not None and raw is None


def test_duplicate_email_is_rejected(browser: TestClient) -> None:
    email = signup(browser)
    with TestClient(browser.app) as other:
        response = other.post("/registro", data={"email": email.upper(), "password": "otra-clave-larga-1"})
    assert response.status_code == 400
    assert "Ya existe una cuenta" in response.text


def test_weak_password_and_bad_email_are_rejected(browser: TestClient) -> None:
    short = browser.post("/registro", data={"email": unique_email(), "password": "corta"})
    assert short.status_code == 400 and "al menos 10" in short.text
    bad = browser.post("/registro", data={"email": "no-es-un-correo", "password": "una-clave-larga-1"})
    assert bad.status_code == 400 and "correo válido" in bad.text


def test_login_and_logout(browser: TestClient) -> None:
    email = signup(browser, password="mi-clave-segura-99")
    browser.post("/salir", follow_redirects=False)
    assert browser.get("/panel", follow_redirects=False).status_code == 303

    wrong = browser.post("/entrar", data={"email": email, "password": "incorrecta-123"})
    assert wrong.status_code == 400 and "incorrectos" in wrong.text

    ok = browser.post("/entrar", data={"email": email, "password": "mi-clave-segura-99"}, follow_redirects=False)
    assert ok.status_code == 303 and ok.headers["location"] == "/panel"
    assert browser.get("/panel").status_code == 200


def test_private_pages_redirect_to_login_with_return_path(browser: TestClient) -> None:
    response = browser.get("/panel/sitios/1", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/entrar?next=/panel/sitios/1"


def test_login_never_redirects_to_external_sites(browser: TestClient) -> None:
    email = signup(browser, password="mi-clave-segura-99")
    browser.post("/salir")
    response = browser.post(
        "/entrar",
        data={"email": email, "password": "mi-clave-segura-99", "next": "//evil.example/robo"},
        follow_redirects=False,
    )
    assert response.headers["location"] == "/panel"


def test_password_hashing_primitives() -> None:
    stored = hash_password("correcta-123")
    assert verify_password("correcta-123", stored)
    assert not verify_password("incorrecta-123", stored)
    assert not verify_password("x", "formato-invalido")
    assert hash_password("correcta-123") != stored  # sal distinta cada vez


def test_api_keys_are_random_and_prefixed() -> None:
    key1, hash1, prefix1 = new_api_key()
    key2, _, _ = new_api_key()
    assert key1.startswith("kz_") and key1 != key2
    assert hash1 == hash_token(key1) and prefix1 == key1[:10]
