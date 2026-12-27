"""Respuestas del agente: página de bloqueo y cabeceras de seguridad."""

from __future__ import annotations

from .engine import Decision

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "SAMEORIGIN"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
)

_REASONS = {403: "Forbidden", 429: "Too Many Requests"}

_PAGE = """<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Acceso bloqueado</title>
<style>
:root{{color-scheme:light dark}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#f2f2f7;color:#1c1c1e;
font:17px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,sans-serif}}
.card{{max-width:420px;margin:16px;padding:32px 28px;background:#fff;border-radius:22px;text-align:center;
box-shadow:0 10px 30px rgba(0,0,0,.08)}}
.icon{{width:56px;height:56px;margin:0 auto 12px;border-radius:16px;background:#ff3b30;display:grid;place-items:center}}
h1{{font-size:22px;margin:0 0 8px}}p{{margin:0 0 12px;color:#636366}}code{{font-size:13px;color:#8e8e93}}
@media (prefers-color-scheme:dark){{body{{background:#000;color:#fff}}.card{{background:#1c1c1e;box-shadow:none}}p{{color:#aeaeb2}}}}
</style></head><body><main class="card">
<div class="icon" aria-hidden="true"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#fff"
stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>
<path d="M9 12l2 2 4-4"/></svg></div>
<h1>{title}</h1><p>{message}</p><p><code>ID del incidente: {incident}</code></p>
<p><code>Protegido por Keizo</code></p></main></body></html>"""


def block_response(decision: Decision) -> tuple[int, list[tuple[str, str]], bytes]:
    """Estado, cabeceras y cuerpo de la respuesta de bloqueo."""
    status = decision.status
    incident = decision.event.id if decision.event else "-"
    if status == 429:
        title = "Demasiadas solicitudes"
        message = "Detectamos demasiadas solicitudes desde tu conexión. Espera unos minutos e inténtalo de nuevo."
    else:
        title = "Acceso bloqueado"
        message = "Esta solicitud fue bloqueada por seguridad. Si crees que es un error, contacta al dueño del sitio."
    body = _PAGE.format(title=title, message=message, incident=incident).encode("utf-8")
    headers = [
        ("content-type", "text/html; charset=utf-8"),
        ("content-length", str(len(body))),
        ("cache-control", "no-store"),
        ("x-kaizo-incident", incident),
        *SECURITY_HEADERS,
    ]
    if decision.retry_after:
        headers.append(("retry-after", str(decision.retry_after)))
    return status, headers, body


def reason_phrase(status: int) -> str:
    return _REASONS.get(status, "Forbidden")
