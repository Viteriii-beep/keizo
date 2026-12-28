"""Plantillas de correo con la marca Keizo: gris titanio estilo Mac, a prueba de clientes de correo.

Diseño robusto para Gmail, Outlook, Apple Mail y móvil: maquetado con tablas, estilos en línea (muchos
clientes quitan <style>), colores sólidos de respaldo (Outlook no pinta degradados ni bordes redondeados) y
ancho fijo de 600 px. El logo es una imagen alojada (los clientes sí muestran imágenes por URL). Estética
gris titanio, limpia y premium; el color de acento cambia según la gravedad (rojo/azul/verde/ámbar).
"""

from __future__ import annotations

import html

# Paleta gris titanio (estilo Mac): el gris es siempre el fondo; el acento cambia según la gravedad.
PAGE = "#e4e4e1"      # fondo gris titanio
CARD = "#ffffff"      # tarjeta
INSET = "#f3f3f1"     # cajas internas (código)
BORDER = "#dcdcd8"
HEADER = "#f6f6f4"
TEXT = "#1d1d1f"      # grafito (texto principal, estilo Apple)
MUTED = "#6e6e73"     # texto secundario

# Acentos por gravedad.
RED = "#e5342b"       # alerta extrema
BLUE = "#0a84ff"      # alerta media / verificación
GREEN = "#2ea043"     # todo bien
AMBER = "#f5a623"     # sospecha
SKY = BLUE            # alias

LOGO_URL = "https://keizo.onrender.com/static/brand/kaizo-logo-512.png"
FONT = "-apple-system,BlinkMacSystemFont,'SF Pro Display','Segoe UI',Roboto,Helvetica,Arial,sans-serif"


def _esc(text: str) -> str:
    return html.escape(text, quote=True)


def paragraphs(text: str) -> str:
    """Convierte el texto plano (con saltos de línea) en párrafos HTML seguros."""
    blocks = [b.strip() for b in text.replace("\r\n", "\n").split("\n\n") if b.strip()]
    out = []
    for block in blocks:
        safe = _esc(block).replace("\n", "<br>")
        out.append(
            f'<p style="margin:0 0 16px;font-family:{FONT};font-size:15px;line-height:1.65;color:{TEXT};">{safe}</p>'
        )
    return "".join(out)


def button(text: str, url: str, accent: str = BLUE) -> str:
    """Botón 'a prueba de balas' (tabla) con el color de acento."""
    safe = _esc(text)
    href = _esc(url)
    return (
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:12px 0 2px;"><tr>'
        f'<td align="center" bgcolor="{accent}" style="border-radius:999px;">'
        f'<a href="{href}" target="_blank" style="display:inline-block;padding:14px 32px;font-family:{FONT};'
        f'font-size:15px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:999px;">{safe} &rarr;</a>'
        "</td></tr></table>"
    )


def code_box(code: str, accent: str = BLUE) -> str:
    """Caja con el código de verificación (etiqueta + dígitos grandes)."""
    safe = _esc(code)
    return (
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%"><tr>'
        f'<td align="center" bgcolor="{INSET}" style="border:1px solid {BORDER};border-radius:14px;padding:24px 16px;">'
        f'<div style="font-family:{FONT};font-size:11px;font-weight:700;letter-spacing:2px;color:{MUTED};text-transform:uppercase;margin-bottom:10px;">Tu c&oacute;digo</div>'
        f'<div style="font-family:{FONT};font-size:38px;font-weight:800;letter-spacing:12px;color:{TEXT};">{safe}</div>'
        "</td></tr></table>"
    )


def _chip(text: str, accent: str) -> str:
    safe = _esc(text).upper()
    return (
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 16px;"><tr>'
        f'<td bgcolor="{accent}" style="border-radius:999px;padding:6px 14px;font-family:{FONT};font-size:11px;'
        f'font-weight:700;letter-spacing:1px;color:#ffffff;text-transform:uppercase;">{safe}</td></tr></table>'
    )


def shell(
    title: str,
    inner_html: str,
    accent: str = BLUE,
    badge: str | None = None,
    logo_url: str | None = None,
) -> str:
    """Envuelve el contenido en la plantilla gris titanio de Keizo y devuelve el HTML completo.

    Sin texto oculto: los filtros de spam lo penalizan."""
    safe_title = _esc(title)
    logo = _esc(logo_url or LOGO_URL)
    chip = _chip(badge, accent) if badge else ""
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>{safe_title}</title></head>
<body style="margin:0;padding:0;background-color:{PAGE};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:{PAGE};padding:32px 12px;">
<tr><td align="center">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:100%;background-color:{CARD};border:1px solid {BORDER};border-radius:20px;overflow:hidden;">
  <tr><td bgcolor="{HEADER}" style="padding:22px 30px;border-bottom:1px solid {BORDER};">
    <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
      <td style="vertical-align:middle;"><img src="{logo}" width="40" height="40" alt="Keizo" style="display:block;border-radius:10px;border:0;outline:none;text-decoration:none;"></td>
      <td style="padding-left:12px;vertical-align:middle;">
        <div style="font-family:{FONT};font-size:19px;font-weight:700;letter-spacing:.2px;color:{TEXT};line-height:1.1;">Keizo</div>
        <div style="font-family:{FONT};font-size:12px;color:{MUTED};line-height:1.1;margin-top:3px;">Protecci&oacute;n web 24/7</div>
      </td>
    </tr></table>
  </td></tr>
  <tr><td style="padding:30px 30px 12px;">
    {chip}<h1 style="margin:0 0 18px;font-family:{FONT};font-size:22px;line-height:1.3;font-weight:700;color:{TEXT};">{safe_title}</h1>
    {inner_html}
  </td></tr>
  <tr><td bgcolor="{HEADER}" style="padding:20px 30px 24px;border-top:1px solid {BORDER};">
    <p style="margin:0;font-family:{FONT};font-size:12.5px;line-height:1.6;color:{MUTED};">
      Enviado por <strong style="color:{TEXT};">Keizo</strong> &middot; protecci&oacute;n web 24/7. Mensaje autom&aacute;tico; no hace falta responder.<br>
      Lo recibes por tu cuenta de Keizo. Puedes pausar los avisos desde tu panel.
    </p>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""
