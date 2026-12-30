"""Páginas públicas: inicio, análisis, reporte, verificación anónima, sello y métrica de visitas."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from .. import __version__
from ..config import settings
from ..db import SessionLocal, utcnow
from ..deps import CurrentUser, DbSession
from ..guides import BY_SLUG, GUIDES
from ..models import Scan, Site
from ..scanner import run_deep_scan, run_quick_scan
from ..scanner.net import TargetError, normalize_domain
from ..services import analytics, mailer, monitor, owner, scans
from ..services.protection import badge_svg, blocked_count
from ..services.verification import (
    DNS_LABEL,
    NOT_FOUND_MESSAGE,
    WELL_KNOWN_PATH,
    meta_tag,
    record_value,
    short_code,
    verify_any,
)
from ..web import BASE_DIR, client_ip, is_internal, limiter, render, visitor_id

router = APIRouter()
INDEXNOW_KEY = "9fe96a5d6b0ba37347b11af7527583f6"  # pública por diseño: le prueba a Bing que el aviso es nuestro
BADGE_WATCH_WINDOW = timedelta(minutes=30)  # el sello dice "Vigilado 24/7" solo si la última revisión es reciente
DomainForm = Annotated[str, Form()]


@router.get("/", response_class=HTMLResponse)
def home(request: Request, db: DbSession, user: CurrentUser) -> HTMLResponse:
    return render(request, "index.html", user=user, google_code=owner.google_code(db))


@router.get("/que-es-keizo", response_class=HTMLResponse)
def about(request: Request, user: CurrentUser) -> HTMLResponse:
    """Explica qué es Keizo en palabras simples, para las personas y para los buscadores."""
    return render(request, "que_es.html", user=user)


@router.get("/guias", response_class=HTMLResponse)
def guide_list(request: Request, user: CurrentUser) -> HTMLResponse:
    return render(request, "guias.html", user=user, guides=GUIDES)


@router.get("/guias/{slug}", response_class=HTMLResponse)
def guide_page(request: Request, user: CurrentUser, slug: str) -> HTMLResponse:
    guide = BY_SLUG.get(slug)
    if guide is None:
        raise HTTPException(404)
    return render(request, "guia.html", user=user, g=guide, guides=GUIDES)


@router.get("/favicon.ico", include_in_schema=False)
def favicon() -> FileResponse:
    cache = {"Cache-Control": "public, max-age=86400"}
    return FileResponse(BASE_DIR / "static" / "favicon.ico", media_type="image/x-icon", headers=cache)


@router.post("/scan", response_model=None)
def scan(request: Request, db: DbSession, user: CurrentUser, domain: DomainForm = "") -> Response:
    vid = visitor_id(request)
    internal = is_internal(request)
    try:
        host = normalize_domain(domain)
    except TargetError as exc:
        return render(request, "index.html", 400, user=user, error=str(exc), domain=domain)

    cached = scans.recent_quick_scan(db, host)
    if cached is not None:
        analytics.track(db, "scan", vid, domain=host, internal=internal)
        return RedirectResponse(f"/r/{cached.id}", status_code=303)

    if not limiter.allow(f"quick:{client_ip(request)}", limit=10, window_seconds=600):
        message = "Hiciste muchos análisis seguidos. Espera unos minutos y vuelve a intentar."
        return render(request, "index.html", 429, user=user, error=message, domain=domain)
    try:
        result = run_quick_scan(host, allow_private=settings.allow_private_targets)
    except TargetError as exc:
        return render(request, "index.html", 400, user=user, error=str(exc), domain=domain)

    saved = scans.save_scan(db, result, vid, internal=internal)
    analytics.track(db, "scan", vid, domain=host, internal=internal)
    return RedirectResponse(f"/r/{saved.id}", status_code=303)


@router.get("/r/{scan_id}", response_class=HTMLResponse)
def report(request: Request, db: DbSession, user: CurrentUser, scan_id: str) -> HTMLResponse:
    found = db.get(Scan, scan_id)
    # Los reportes profundos pueden revelar fallas graves: solo los ve quien los pidió.
    if found is None or (found.kind == "deep" and found.visitor_id != visitor_id(request)):
        raise HTTPException(status_code=404)
    return render(request, "report.html", user=user, scan=found, r=json.loads(found.result_json))


# --------------------------------------------- Análisis profundo sin cuenta
def _verify_context(domain: str, token: str, verified: bool, error: str = "") -> dict:
    return {
        "domain": domain,
        "record_value": record_value(token),
        "short_code": short_code(token),
        "meta_tag": meta_tag(token),
        "dns_label": DNS_LABEL,
        "well_known_path": WELL_KNOWN_PATH,
        "action": "/verificar",
        "poll_url": f"/verificar/estado?d={quote(domain)}",
        "verified": verified,
        "error": error,
    }


@router.get("/verificar", response_class=HTMLResponse)
def verify_page(request: Request, db: DbSession, user: CurrentUser, d: str = "") -> HTMLResponse:
    try:
        host = normalize_domain(d)
    except TargetError as exc:
        return render(request, "index.html", 400, user=user, error=str(exc), domain=d)
    claim, created = scans.get_or_create_claim(db, visitor_id(request), host)
    if created:
        analytics.track(db, "verify_start", visitor_id(request), domain=host, internal=is_internal(request))
    context = _verify_context(host, claim.token, scans.claim_is_valid(claim))
    return render(request, "verify.html", user=user, **context)


@router.post("/verificar", response_model=None)
def verify_submit(
    request: Request, db: DbSession, user: CurrentUser, domain: DomainForm = "", method: DomainForm = "dns"
) -> Response:
    try:
        host = normalize_domain(domain)
    except TargetError as exc:
        return render(request, "index.html", 400, user=user, error=str(exc), domain=domain)
    claim = scans.latest_claim(db, visitor_id(request), host)
    if claim is None:
        return RedirectResponse(f"/verificar?d={quote(host)}", status_code=303)
    if not limiter.allow(f"verify:{client_ip(request)}", limit=20, window_seconds=600):
        context = _verify_context(host, claim.token, False, "Demasiados intentos. Espera unos minutos.")
        return render(request, "verify.html", 429, user=user, **context)

    found = verify_any(host, claim.token, allow_private=settings.allow_private_targets)
    if found is None:
        hint = NOT_FOUND_MESSAGE
        return render(request, "verify.html", user=user, **_verify_context(host, claim.token, False, hint))

    scans.mark_claim_verified(db, claim, found)
    analytics.track(db, "verified", visitor_id(request), domain=host, internal=is_internal(request))
    return RedirectResponse(f"/verificar?d={quote(host)}", status_code=303)


@router.get("/verificar/estado")
def verify_status(request: Request, db: DbSession, d: str = "") -> JSONResponse:
    """La página de verificación consulta esto sola cada pocos segundos."""
    try:
        host = normalize_domain(d)
    except TargetError:
        return JSONResponse({"verified": False}, status_code=400)
    claim = scans.latest_claim(db, visitor_id(request), host)
    if claim is None:
        return JSONResponse({"verified": False}, status_code=404)
    if scans.claim_is_valid(claim):
        return JSONResponse({"verified": True})
    if not limiter.allow(f"verify-poll:{visitor_id(request)}:{host}", limit=60, window_seconds=600):
        return JSONResponse({"verified": False, "retry": True}, status_code=429)
    found = verify_any(host, claim.token, allow_private=settings.allow_private_targets)
    if found is None:
        return JSONResponse({"verified": False})
    scans.mark_claim_verified(db, claim, found)
    analytics.track(db, "verified", visitor_id(request), domain=host, internal=is_internal(request))
    return JSONResponse({"verified": True})


@router.post("/profundo", response_model=None)
def deep_scan(request: Request, db: DbSession, user: CurrentUser, domain: DomainForm = "") -> Response:
    vid = visitor_id(request)
    try:
        host = normalize_domain(domain)
    except TargetError as exc:
        return render(request, "index.html", 400, user=user, error=str(exc), domain=domain)

    if not scans.claim_is_valid(scans.latest_claim(db, vid, host)):
        return render(
            request,
            "message.html",
            403,
            user=user,
            title="Primero verifica tu web",
            message="Por seguridad, el análisis profundo solo se hace en webs que demuestres que son tuyas.",
            link=f"/verificar?d={quote(host)}",
            link_text="Verificar mi web",
            icon_name="lock",
        )
    if not limiter.allow(f"deep:{vid}", limit=3, window_seconds=600):
        return render(
            request,
            "message.html",
            429,
            user=user,
            title="Espera un momento",
            message="Ya hiciste varios análisis profundos seguidos. Intenta de nuevo en unos minutos.",
            link="/",
            link_text="Volver al inicio",
            icon_name="clock",
            color="orange",
        )
    try:
        result = run_deep_scan(host, allow_private=settings.allow_private_targets)
    except TargetError as exc:
        return render(request, "index.html", 400, user=user, error=str(exc), domain=domain)

    saved = scans.save_scan(db, result, vid, internal=is_internal(request))
    analytics.track(db, "deep_scan", vid, domain=host, internal=is_internal(request))
    return RedirectResponse(f"/r/{saved.id}", status_code=303)


# ------------------------------------------------------------------ Sello
@router.get("/badge/{public_id}.svg")
def badge(db: DbSession, public_id: str) -> Response:
    monitor.watcher.flush(SessionLocal)  # el sello se decide con la última revisión, no con la última guardada
    site = db.scalar(select(Site).where(Site.public_id == public_id))
    if site is None:
        raise HTTPException(status_code=404)
    now = utcnow()
    recently_seen = site.agent_last_seen_at is not None and (now - site.agent_last_seen_at).days < 1
    watched = (
        site.monitor_status == "up" and site.monitor_checked_at is not None and now - site.monitor_checked_at < BADGE_WATCH_WINDOW
    )
    svg = badge_svg(
        active=bool(site.verified_at and recently_seen),
        blocked=blocked_count(db, site),
        watched=bool(site.verified_at and watched),
    )
    return Response(
        svg,
        media_type="image/svg+xml",
        headers={
            "Cache-Control": "public, max-age=300",
            "Cross-Origin-Resource-Policy": "cross-origin",
            "Content-Security-Policy": "default-src 'none'",
        },
    )


# ----------------------------------------------- Métrica de visitas reales
def _store_page_view(path: str, vid: str) -> None:
    with SessionLocal() as db:
        analytics.record_page_view(db, path, vid)


@router.post("/t", status_code=204)
async def page_view(request: Request) -> Response:
    """Confirmación de visita enviada por el navegador (JavaScript). Los robots no la envían."""
    body = await request.body()
    if len(body) <= 512 and not is_internal(request):
        try:
            path = json.loads(body).get("p", "")
        except (ValueError, AttributeError):
            path = ""
        vid = visitor_id(request)
        if isinstance(path, str) and path.startswith("/") and limiter.allow(f"pv:{vid}", 120, 600):
            await run_in_threadpool(_store_page_view, path, vid)
    return Response(status_code=204)


@router.get("/health")
def health() -> dict[str, object]:
    return {"ok": True, "version": __version__, "mail": mailer.available()}


@router.get("/robots.txt", include_in_schema=False)
def robots() -> Response:
    """Guía para los buscadores: indexa lo público, nunca las áreas privadas."""
    base = settings.public_url.rstrip("/")
    body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /panel\n"
        "Disallow: /cuenta\n"
        "Disallow: /admin\n"
        "Disallow: /api/\n"
        "Disallow: /r/\n"
        "Disallow: /verificar/estado\n"
        f"Sitemap: {base}/sitemap.xml\n"
    )
    return Response(body, media_type="text/plain; charset=utf-8")


@router.get(f"/{INDEXNOW_KEY}.txt", include_in_schema=False)
def indexnow_key() -> Response:
    """Archivo que pide IndexNow (Bing, DuckDuckGo, Yahoo) para aceptar avisos de páginas nuevas."""
    return Response(INDEXNOW_KEY, media_type="text/plain; charset=utf-8")


@router.get("/sitemap.xml", include_in_schema=False)
def sitemap() -> Response:
    """Mapa del sitio para Google: las páginas públicas que queremos que aparezcan."""
    base = settings.public_url.rstrip("/")
    paths = ("/", "/que-es-keizo", "/guias", *(f"/guias/{guide.slug}" for guide in GUIDES), "/precios", "/registro")
    urls = "".join(f"<url><loc>{base}{path}</loc></url>" for path in paths)
    body = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'
    return Response(body, media_type="application/xml")
