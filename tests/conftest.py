from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

# Base de datos temporal y configuración de prueba ANTES de importar la app.
_tmp = pathlib.Path(tempfile.mkdtemp(prefix="kaizo-test-"))
os.environ["DATABASE_URL"] = f"sqlite:///{(_tmp / 'test.db').as_posix()}"
os.environ["APP_NAME"] = "Keizo"
os.environ["SECURE_COOKIES"] = "0"
os.environ["TRUST_PROXY"] = "0"
os.environ["ALLOW_PRIVATE_TARGETS"] = "1"
os.environ["ADMIN_USER"] = "admin"
os.environ["ADMIN_PASSWORD"] = "clave-de-prueba"
os.environ["PUBLIC_URL"] = "https://kaizo.test"
# Sin vigilancia en segundo plano ni visitas reales a internet al conectar webs (las pruebas la simulan).
os.environ["MONITOR_ENABLED"] = "0"
# Pagos de prueba: llaves falsas; las pruebas reemplazan el cliente de Recurrente por uno simulado.
WEBHOOK_SECRET = "whsec_" + __import__("base64").b64encode(b"clave-de-prueba-del-webhook-32by").decode()
os.environ["RECURRENTE_SECRET_KEY"] = "sk_test_solo_para_pruebas"
os.environ["RECURRENTE_WEBHOOK_SECRET"] = WEBHOOK_SECRET
# Las pruebas nunca usan las llaves reales de PayPal del .env (las de PayPal usan una API simulada).
for _key in ("PAYPAL_CLIENT_ID", "PAYPAL_CLIENT_SECRET", "PAYPAL_PLAN_ID", "PAYPAL_WEBHOOK_ID"):
    os.environ[_key] = ""
# Ni las llaves reales de WhatsApp o del SMS de tu celular: las pruebas usan el modo prueba o una API simulada.
for _key in ("WHATSAPP_TOKEN", "WHATSAPP_PHONE_NUMBER_ID", "SMS_GATEWAY_USER", "SMS_GATEWAY_PASSWORD", "SMS_GATEWAY_URL"):
    os.environ[_key] = ""
os.environ["WHATSAPP_LINK"] = "0"  # nunca se conecta al WhatsApp vinculado de verdad
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient

from app.main import app

BROWSER_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
)


@pytest.fixture(autouse=True)
def reset_rate_limits():
    """Cada prueba empieza con los límites anti-abuso en cero (todas usan la misma IP)."""
    from app.web import limiter

    limiter._hits.clear()
    yield


def unique_domain(prefix: str = "negocio") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}.com"


def unique_email() -> str:
    return f"ana-{uuid.uuid4().hex[:8]}@example.com"


@pytest.fixture
def browser() -> TestClient:
    """Un visitante con navegador real (cuenta en las métricas)."""
    with TestClient(app, headers={"user-agent": BROWSER_UA}) as client:
        yield client


@pytest.fixture
def robot() -> TestClient:
    """Un cliente automático (no debe contar en las métricas)."""
    with TestClient(app, headers={"user-agent": "python-requests/2.32"}) as client:
        yield client


def signup(client: TestClient, email: str | None = None, password: str = "una-clave-segura-123") -> str:
    email = email or unique_email()
    response = client.post("/registro", data={"email": email, "password": password}, follow_redirects=False)
    assert response.status_code == 303, response.text
    return email


@pytest.fixture
def user_client(browser: TestClient) -> TestClient:
    signup(browser)
    return browser


@pytest.fixture
def verified_site(user_client: TestClient, monkeypatch):
    """Un sitio agregado y verificado por el usuario de user_client. Devuelve (id, dominio)."""
    import app.services.sites as sites_service

    monkeypatch.setattr(sites_service, "verify_any", lambda *a, **k: "dns")
    domain = unique_domain()
    response = user_client.post("/panel/sitios", data={"domain": domain}, follow_redirects=False)
    site_id = int(response.headers["location"].rsplit("/", 1)[1])
    user_client.post(f"/panel/sitios/{site_id}/verificar", data={"method": "dns"}, follow_redirects=False)
    return site_id, domain


# ---------------------------------------------------- Web insegura de prueba
INSECURE_HOME = (
    b'<html><head><meta name="generator" content="WordPress 6.4.2"></head>'
    b'<body><script src="http://cdn.ejemplo.com/x.js"></script></body></html>'
)

ROUTES = {
    "/": (
        200,
        {
            "Content-Type": "text/html",
            "Server": "Apache/2.4.41 (Ubuntu)",
            "X-Powered-By": "PHP/7.4.3",
            "Set-Cookie": "PHPSESSID=abc123; path=/",
        },
        INSECURE_HOME,
    ),
    "/.env": (200, {"Content-Type": "text/plain"}, b"APP_ENV=production\nDB_PASSWORD=supersecreto\n"),
    "/.git/HEAD": (200, {"Content-Type": "text/plain"}, b"ref: refs/heads/main\n"),
    "/wp-json/wp/v2/users": (
        200,
        {"Content-Type": "application/json"},
        json.dumps([{"id": 1, "slug": "admin"}, {"id": 2, "slug": "carmen"}]).encode(),
    ),
    "/xmlrpc.php": (405, {"Content-Type": "text/plain"}, b"XML-RPC server accepts POST requests only."),
    "/wp-content/uploads/": (
        200,
        {"Content-Type": "text/html"},
        b"<html><head><title>Index of /wp-content/uploads</title></head><body></body></html>",
    ),
    "/salir": (302, {"Location": "http://otro-dominio.example/"}, b""),
}
SOFT_404 = (200, {"Content-Type": "text/html"}, b"<html><body>Pagina no encontrada</body></html>")


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        status, headers, body = ROUTES.get(self.path, SOFT_404)
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="session")
def insecure_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
