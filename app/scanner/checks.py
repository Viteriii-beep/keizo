"""Revisiones de seguridad.

- Análisis rápido: solo mira lo que cualquier navegador ve al abrir la web.
- Análisis profundo: busca archivos peligrosos expuestos. Solo se usa con
  dominios verificados (ver app/verify.py).
"""

from __future__ import annotations

import json
import re
import socket
import ssl
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, date, datetime
from urllib.parse import urlsplit

import certifi

from .findings import Report
from .net import Page, SafeFetcher, normalize_domain

# Fin del soporte de seguridad de cada versión de PHP (php.net/supported-versions).
PHP_EOL = {
    (7, 4): date(2022, 11, 28),
    (8, 0): date(2023, 11, 26),
    (8, 1): date(2025, 12, 31),
    (8, 2): date(2026, 12, 31),
    (8, 3): date(2027, 12, 31),
    (8, 4): date(2028, 12, 31),
    (8, 5): date(2029, 12, 31),
}
SESSION_COOKIE_RE = re.compile(r"sess|sid|token|auth|login|jwt", re.I)
GENERATOR_RES = (
    re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]*content=[\"']([^\"']+)", re.I),
    re.compile(r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]*name=[\"']generator[\"']", re.I),
)
MIXED_CONTENT_RE = re.compile(r"<(?:script|iframe)\b[^>]*?\bsrc\s*=\s*[\"'](http://[^\"']+)", re.I)
PHP_VERSION_RE = re.compile(r"PHP/(\d+)\.(\d+)(?:\.\d+)?", re.I)


# ---------------------------------------------------------------- utilidades
def php_is_eol(major: int, minor: int, today: date | None = None) -> bool:
    today = today or date.today()
    if (major, minor) in PHP_EOL:
        return today > PHP_EOL[(major, minor)]
    return (major, minor) < (7, 4)


def classify_tls_error(exc: ssl.SSLCertVerificationError) -> dict:
    """Traduce el error de certificado. 'chain' = válido pero sin cadena intermedia completa."""
    message = (getattr(exc, "verify_message", "") or str(exc)).lower()
    if "local issuer" in message:
        # Los navegadores suelen completar la cadena solos; apps y celulares viejos fallan.
        return {"status": "chain", "reason": "el servidor no envía la cadena de certificados intermedios"}
    if "expired" in message:
        reason = "el certificado está vencido"
    elif "self-signed" in message or "self signed" in message:
        reason = "el certificado es autofirmado (no lo emitió una entidad de confianza)"
    elif "mismatch" in message or "match" in message:
        reason = "el certificado pertenece a otro dominio"
    else:
        reason = "el navegador no puede confiar en el certificado"
    return {"status": "invalid", "reason": reason}


def probe_tls(host: str, timeout: float = 8.0) -> dict:
    """Conecta al puerto 443 y revisa el certificado con las mismas raíces que usan los navegadores."""
    context = ssl.create_default_context(cafile=certifi.where())
    try:
        with (
            socket.create_connection((host, 443), timeout=timeout) as sock,
            context.wrap_socket(sock, server_hostname=host) as tls,
        ):
            cert = tls.getpeercert() or {}
            version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        return classify_tls_error(exc)
    except ssl.SSLError:
        return {"status": "invalid", "reason": "el servidor no completó la conexión segura"}
    except OSError:
        return {"status": "unavailable"}
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(str(cert["notAfter"])), tz=UTC)
    return {
        "status": "ok",
        "days_left": (expires - datetime.now(UTC)).days,
        "issuer": _issuer_name(cert.get("issuer", ())),
        "version": version,
        "expires": expires.date().isoformat(),
    }


def _issuer_name(issuer: object) -> str:
    """Nombre de la organización que emitió el certificado (formato de ssl.getpeercert)."""
    for rdn in issuer if isinstance(issuer, tuple) else ():
        for item in rdn:
            if isinstance(item, tuple) and len(item) == 2 and item[0] == "organizationName":
                return str(item[1])
    return "desconocido"


# ------------------------------------------------------ revisiones de página
def check_headers(page: Page, report: Report) -> None:
    h = page.headers
    if page.is_https:
        if "strict-transport-security" in h:
            report.ok("HSTS activo: los navegadores siempre usan la conexión cifrada")
        else:
            report.fail("missing_hsts")

    csp = h.get("content-security-policy", "")
    if csp:
        report.ok("Tiene Política de Seguridad de Contenido (CSP)")
    else:
        report.fail("missing_csp")

    if h.get("x-frame-options") or "frame-ancestors" in csp.lower():
        report.ok("Protegida contra clickjacking")
    else:
        report.fail("missing_frame_protection")

    if h.get("x-content-type-options", "").strip().lower() == "nosniff":
        report.ok("Tiene X-Content-Type-Options")
    else:
        report.fail("missing_nosniff")

    if "referrer-policy" in h:
        report.ok("Tiene política de Referrer")
    else:
        report.fail("missing_referrer_policy")

    server = h.get("server", "")
    powered = h.get("x-powered-by", "")
    php = PHP_VERSION_RE.search(f"{server} {powered}")
    if php and php_is_eol(int(php.group(1)), int(php.group(2))):
        report.fail("php_eol", evidence=php.group(0), value=php.group(0))
    if re.search(r"\d", server):
        report.fail("server_version_leak", evidence=server, value=server[:60])
    if powered and not report.has("php_eol"):
        report.fail("powered_by_leak", evidence=powered, value=powered[:60])


def check_cookies(page: Page, report: Report) -> None:
    raw_cookies = page.headers.get_list("set-cookie")
    problems = []
    for raw in raw_cookies:
        name = raw.split("=", 1)[0].strip()
        attrs = {part.strip().split("=", 1)[0].lower() for part in raw.split(";")[1:]}
        missing = []
        if page.is_https and "secure" not in attrs:
            missing.append("Secure")
        if SESSION_COOKIE_RE.search(name) and "httponly" not in attrs:
            missing.append("HttpOnly")
        if missing:
            problems.append(f"{name} (sin {', '.join(missing)})")
    if problems:
        report.fail("insecure_cookies", evidence="; ".join(problems), names=", ".join(problems[:3]))
    elif raw_cookies:
        report.ok("Las cookies tienen sus atributos de seguridad")


def check_content(page: Page, report: Report) -> None:
    text = page.text
    generator = next((m.group(1).strip() for rx in GENERATOR_RES if (m := rx.search(text))), None)
    cms = generator.split()[0] if generator else None
    if not cms and ("/wp-content/" in text or "/wp-includes/" in text):
        cms = "WordPress"
    if cms:
        report.meta["cms"] = generator or cms
    if generator and re.search(r"\d", generator):
        report.fail("cms_version_leak", evidence=generator, cms=cms)
    elif cms:
        report.ok(f"Detectamos {cms}, pero no muestra su versión")

    if page.is_https:
        mixed = MIXED_CONTENT_RE.search(text)
        if mixed:
            report.fail("mixed_content", evidence=mixed.group(1), example=mixed.group(1)[:120])
        else:
            report.ok("No carga scripts sin cifrar")


# ----------------------------------------------------------- análisis rápido
def _quick(fetcher: SafeFetcher, host: str, report: Report) -> Page | None:
    tls = probe_tls(host)
    report.meta["tls"] = tls

    page = None
    if tls["status"] != "unavailable":
        page = fetcher.get(f"https://{host}/", insecure=tls["status"] in ("invalid", "chain"))
    if page is None:
        page = fetcher.get(f"http://{host}/", insecure=True)
    if page is None:
        report.fail("site_down", evidence=fetcher.last_error)
        return None

    if tls["status"] == "ok":
        report.ok(f"Certificado SSL válido, emitido por {tls['issuer']}, vence en {tls['days_left']} días")
        # Los certificados con renovación automática se renuevan con semanas de margen,
        # así que solo avisamos cuando queda tan poco que la renovación probablemente falló.
        if tls["days_left"] < 7:
            report.fail("tls_expiring_soon", days=tls["days_left"])
        elif tls["days_left"] < 14:
            report.fail("tls_expiring", days=tls["days_left"])
    elif tls["status"] == "chain":
        report.fail("tls_chain_incomplete")
    elif tls["status"] == "invalid":
        report.fail("tls_invalid", reason=tls["reason"])
    else:
        report.fail("no_https")

    if tls["status"] != "unavailable":
        plain = fetcher.get(f"http://{host}/", insecure=True)
        if plain is None:
            report.ok("Solo responde por HTTPS (la versión sin cifrar está cerrada)")
        elif plain.is_https:
            report.ok("Redirige automáticamente de http:// a https://")
        else:
            report.fail("no_https_redirect")

    if page.status >= 500:
        report.fail("server_error", status=page.status)
    else:
        report.ok(f"Tu web responde ({page.elapsed_ms} ms)")

    report.meta.update(response_ms=page.elapsed_ms, final_url=page.url, server=page.headers.get("server", ""))
    check_headers(page, report)
    check_cookies(page, report)
    check_content(page, report)
    return page


def run_quick_scan(domain: str, allow_private: bool = False) -> dict:
    host = normalize_domain(domain)
    with SafeFetcher(allow_private=allow_private) as fetcher:
        fetcher.check_host(host)
        report = Report(host, "quick")
        _quick(fetcher, host, report)
    return report.to_dict()


# --------------------------------------------------------- análisis profundo
def _not_html(page: Page) -> bool:
    head = page.text[:1000].lower()
    return "<html" not in head and "<!doctype" not in head and "<body" not in head


def _is_env(page: Page) -> bool:
    return _not_html(page) and re.search(r"(?m)^\s*[A-Z][A-Z0-9_]{2,}\s*=", page.text) is not None


def _is_sql(page: Page) -> bool:
    return _not_html(page) and re.search(r"(?i)\b(INSERT INTO|CREATE TABLE)\s+`?\w", page.text) is not None


def _is_phpinfo(page: Page) -> bool:
    return "phpinfo()" in page.text or ("PHP Version" in page.text and "PHP License" in page.text)


def _wp_users(page: Page) -> dict[str, str] | None:
    try:
        data = json.loads(page.text)
    except ValueError:
        return None
    if isinstance(data, list):
        names = [str(u["slug"]) for u in data if isinstance(u, dict) and u.get("slug")]
        if names:
            return {"names": ", ".join(names[:5])}
    return None


@dataclass(frozen=True)
class Probe:
    path: str
    finding: str
    check: Callable[[Page], object]
    statuses: tuple[int, ...] = (200,)


PROBES: tuple[Probe, ...] = (
    Probe("/.env", "exposed_env", _is_env),
    Probe("/.git/HEAD", "exposed_git", lambda p: p.text.startswith("ref: refs/")),
    Probe("/.git/config", "exposed_git", lambda p: _not_html(p) and "[core]" in p.text),
    *(
        Probe(path, "exposed_config_backup", lambda p: "DB_PASSWORD" in p.text and "define(" in p.text)
        for path in ("/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save", "/wp-config.old")
    ),
    *(Probe(path, "exposed_db_dump", _is_sql) for path in ("/backup.sql", "/db.sql", "/database.sql", "/dump.sql")),
    *(
        Probe(path, "exposed_archive", lambda p: p.body.startswith(b"PK\x03\x04"))
        for path in ("/backup.zip", "/site.zip", "/www.zip", "/public_html.zip")
    ),
    Probe(
        "/.htpasswd",
        "exposed_htpasswd",
        lambda p: _not_html(p) and re.search(r"(?m)^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$)", p.text),
    ),
    Probe("/phpinfo.php", "exposed_phpinfo", _is_phpinfo),
    Probe("/info.php", "exposed_phpinfo", _is_phpinfo),
    Probe("/server-status", "exposed_server_status", lambda p: "Apache Server Status" in p.text),
    Probe("/.DS_Store", "exposed_ds_store", lambda p: p.body[:8] == b"\x00\x00\x00\x01Bud1"),
    *(
        Probe(path, "directory_listing", lambda p: re.search(r"<title>\s*Index of /", p.text, re.I))
        for path in ("/wp-content/uploads/", "/uploads/", "/images/", "/backup/")
    ),
    Probe("/wp-json/wp/v2/users", "wp_user_enum", _wp_users),
    # WordPress responde 405 a un GET en xmlrpc.php cuando está activo.
    Probe(
        "/xmlrpc.php",
        "wp_xmlrpc",
        lambda p: "XML-RPC server accepts POST requests only" in p.text,
        statuses=(200, 405),
    ),
    Probe(
        "/phpmyadmin/",
        "phpmyadmin_exposed",
        lambda p: "phpmyadmin" in p.text.lower() and ("pma_username" in p.text or "input_username" in p.text),
    ),
    Probe("/wp-login.php", "login_exposed", lambda p: 'name="log"' in p.text and "wp-submit" in p.text),
)
SECRET_FILES = (
    "exposed_env",
    "exposed_git",
    "exposed_config_backup",
    "exposed_db_dump",
    "exposed_archive",
    "exposed_htpasswd",
)


def deep_checks(fetcher: SafeFetcher, base_url: str, report: Report, *, insecure: bool, allowed_hosts: set[str]) -> None:
    """Busca archivos y paneles peligrosos. Nunca sigue redirecciones a otros dominios."""

    def fetch(probe: Probe) -> Page | None:
        return fetcher.get(base_url + probe.path, insecure=insecure, allowed_hosts=allowed_hosts)

    with ThreadPoolExecutor(max_workers=6) as pool:
        pages = list(pool.map(fetch, PROBES))

    for probe, page in zip(PROBES, pages, strict=True):
        if page is None or page.status not in probe.statuses:
            continue
        result = probe.check(page)
        if result:
            values = result if isinstance(result, dict) else {}
            report.fail(probe.finding, evidence=probe.path, path=probe.path, **values)

    report.meta["deep_checks"] = len(PROBES)
    if not report.has(*SECRET_FILES):
        report.ok("No encontramos archivos secretos expuestos (.env, .git, copias de seguridad)")
    if not report.has("phpmyadmin_exposed"):
        report.ok("phpMyAdmin no está expuesto a internet")
    if not report.has("directory_listing"):
        report.ok("Tus carpetas no se pueden listar desde afuera")
    if "wordpress" in str(report.meta.get("cms", "")).lower():
        if not report.has("wp_user_enum"):
            report.ok("Los usuarios de WordPress están ocultos")
        if not report.has("wp_xmlrpc"):
            report.ok("XML-RPC de WordPress está desactivado")


def run_deep_scan(domain: str, allow_private: bool = False) -> dict:
    host = normalize_domain(domain)
    with SafeFetcher(allow_private=allow_private) as fetcher:
        fetcher.check_host(host)
        report = Report(host, "deep")
        page = _quick(fetcher, host, report)
        if page is not None:
            # Solo se analiza el dominio verificado (y su variante con/sin www).
            bare = host.removeprefix("www.")
            allowed = {host, bare, f"www.{bare}"}
            final = urlsplit(page.url)
            target = final.hostname if final.hostname in allowed else host
            base_url = f"{final.scheme}://{target}"
            insecure = report.meta["tls"]["status"] in ("invalid", "chain")
            deep_checks(fetcher, base_url, report, insecure=insecure, allowed_hosts=allowed)
    return report.to_dict()
