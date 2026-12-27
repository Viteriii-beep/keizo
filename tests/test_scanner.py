import ssl
from datetime import date

import httpx
import pytest

from app.scanner.checks import (
    check_content,
    check_cookies,
    check_headers,
    classify_tls_error,
    deep_checks,
    php_is_eol,
)
from app.scanner.findings import Report, grade_for
from app.scanner.net import Page, SafeFetcher, TargetError, normalize_domain


def ids(report: Report) -> set[str]:
    return {f["id"] for f in report.findings}


def make_page(url="https://minegocio.com/", headers=None, body=b"<html></html>") -> Page:
    return Page(url=url, status=200, headers=httpx.Headers(headers or {}), body=body, elapsed_ms=50)


# ------------------------------------------------------- dominios y red
@pytest.mark.parametrize(
    "raw, expected",
    [
        ("minegocio.com", "minegocio.com"),
        ("  https://MiNegocio.com/contacto?x=1 ", "minegocio.com"),
        ("www.tienda.com.co", "www.tienda.com.co"),
        ("panadería.com", "xn--panadera-i2a.com"),
    ],
)
def test_normalize_domain_accepts_real_domains(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "localhost", "127.0.0.1", "http://10.0.0.1", "foo", "-malo-.com", "a..com"])
def test_normalize_domain_rejects_invalid_targets(raw):
    with pytest.raises(TargetError):
        normalize_domain(raw)


def test_private_addresses_are_blocked_by_default():
    with SafeFetcher(allow_private=False) as fetcher, pytest.raises(TargetError):
        fetcher.check_host("localhost")


def test_redirects_to_other_domains_are_not_followed(insecure_site):
    with SafeFetcher(allow_private=True) as fetcher:
        assert fetcher.get(insecure_site + "/salir", allowed_hosts={"127.0.0.1"}) is None


# --------------------------------------------------- revisiones de página
def test_insecure_homepage_is_flagged(insecure_site):
    report = Report("127.0.0.1", "quick")
    with SafeFetcher(allow_private=True) as fetcher:
        page = fetcher.get(insecure_site + "/")
    check_headers(page, report)
    check_cookies(page, report)
    check_content(page, report)

    found = ids(report)
    assert {
        "missing_csp",
        "missing_frame_protection",
        "missing_nosniff",
        "missing_referrer_policy",
        "server_version_leak",
        "php_eol",
        "insecure_cookies",
        "cms_version_leak",
    } <= found
    # Es una página http: HSTS y contenido mixto no aplican.
    assert "missing_hsts" not in found and "mixed_content" not in found
    # PHP sin soporte reemplaza al aviso genérico de tecnología expuesta.
    assert "powered_by_leak" not in found


def test_well_protected_page_has_no_header_findings():
    page = make_page(
        headers={
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Server": "nginx",
            "Set-Cookie": "session=abc; Secure; HttpOnly; SameSite=Lax",
        }
    )
    report = Report("minegocio.com", "quick")
    check_headers(page, report)
    check_cookies(page, report)
    assert report.findings == []
    assert len(report.passed) >= 5


def test_mixed_content_on_https_page():
    page = make_page(body=b'<script src="http://cdn.viejo.com/jquery.js"></script>')
    report = Report("minegocio.com", "quick")
    check_content(page, report)
    assert "mixed_content" in ids(report)


@pytest.mark.parametrize(
    "message, status",
    [
        ("unable to get local issuer certificate", "chain"),
        ("certificate has expired", "invalid"),
        ("self-signed certificate", "invalid"),
        ("Hostname mismatch, certificate is not valid for 'x.com'.", "invalid"),
    ],
)
def test_tls_errors_are_classified_without_false_alarms(message, status):
    exc = ssl.SSLCertVerificationError(1, message)
    exc.verify_message = message
    assert classify_tls_error(exc)["status"] == status


def test_php_support_dates():
    assert php_is_eol(7, 4, date(2026, 12, 9))
    assert php_is_eol(8, 1, date(2026, 12, 9))
    assert not php_is_eol(8, 2, date(2026, 12, 9))
    assert php_is_eol(8, 2, date(2027, 1, 1))
    assert not php_is_eol(9, 0, date(2026, 12, 9))


# ------------------------------------------------------ análisis profundo
def test_deep_checks_find_real_problems_without_false_positives(insecure_site):
    report = Report("127.0.0.1", "deep")
    with SafeFetcher(allow_private=True) as fetcher:
        deep_checks(fetcher, insecure_site, report, insecure=False, allowed_hosts={"127.0.0.1"})

    found = ids(report)
    assert {"exposed_env", "exposed_git", "wp_user_enum", "wp_xmlrpc", "directory_listing"} <= found
    # El servidor responde 200 con HTML para todo lo demás: nada de eso debe contar.
    assert not found & {
        "exposed_archive",
        "exposed_db_dump",
        "exposed_config_backup",
        "exposed_phpinfo",
        "phpmyadmin_exposed",
        "exposed_htpasswd",
        "exposed_ds_store",
        "exposed_server_status",
        "login_exposed",
    }
    users = next(f for f in report.findings if f["id"] == "wp_user_enum")
    assert "admin" in users["description"] and "carmen" in users["description"]


# ------------------------------------------------------------ puntuación
def test_score_and_grade():
    report = Report("minegocio.com", "quick")
    assert report.score == 100 and grade_for(report.score) == "A"
    report.fail("exposed_env")
    report.fail("phpmyadmin_exposed")
    report.fail("exposed_env")  # duplicado: no cuenta dos veces
    assert report.score == 55
    assert report.to_dict()["grade"] == "D"


def test_site_down_scores_zero():
    report = Report("minegocio.com", "quick")
    report.fail("site_down")
    assert report.to_dict()["score"] == 0
    assert report.to_dict()["grade"] == "F"
