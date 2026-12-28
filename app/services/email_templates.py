"""Plantillas de correo con la marca Keizo: HTML premium, oscuro y sky-blue, a prueba de clientes de correo.

Diseño robusto para Gmail, Outlook, Apple Mail y móvil: maquetado con tablas, estilos en línea (muchos
clientes quitan <style>), colores sólidos (Outlook no pinta degradados ni bordes redondeados) y ancho fijo de
600 px. Sin imágenes externas (no se rompen ni piden "mostrar imágenes"): la marca se dibuja con HTML/CSS.
"""

from __future__ import annotations

import html

# Paleta Keizo (coherente con la web: oscuro premium, acento sky-blue; sin rosa ni violeta).
BG = "#0b0f17"
CARD = "#141b2d"
HEADER = "#0b1324"
BORDER = "#26314d"
TEXT = "#e6ecf5"
MUTED = "#8a97b0"
SKY = "#2f9bff"
RED = "#e5484d"
GREEN = "#2ec56e"

FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"


def _esc(text: str) -> str:
    return html.escape(text, quote=True)


def paragraphs(text: str) -> str:
    """Convierte el texto plano (con saltos de línea) en párrafos HTML seguros."""
    blocks = [b.strip() for b in text.replace("\r\n", "\n").split("\n\n") if b.strip()]
    out = []
    for block in blocks:
        safe = _esc(block).replace("\n", "<br>")
        out.append(
            f'<p style="margin:0 0 16px;font-family:{FONT};font-size:15px;line-height:1.6;color:{TEXT};">{safe}</p>'
        )
    return "".join(out)


def button(text: str, url: str, accent: str = SKY) -> str:
    """Botón 'a prueba de balas' (tabla), para que se vea igual en todos los clientes."""
    safe = _esc(text)
    href = _esc(url)
    return (
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 4px;"><tr>'
        f'<td align="center" bgcolor="{accent}" style="border-radius:10px;">'
        f'<a href="{href}" target="_blank" style="display:inline-block;padding:13px 28px;font-family:{FONT};'
        f'font-size:15px;font-weight:700;color:#ffffff;text-decoration:none;border-radius:10px;">{safe}</a>'
        "</td></tr></table>"
    )


def code_box(code: str, accent: str = SKY) -> str:
    """Caja grande con el código de verificación."""
    safe = _esc(code)
    return (
        f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%"><tr>'
        f'<td align="center" bgcolor="#0e1626" style="border:1px solid {BORDER};border-radius:12px;padding:22px 16px;">'
        f'<div style="font-family:{FONT};font-size:34px;font-weight:800;letter-spacing:10px;color:#ffffff;">{safe}</div>'
        "</td></tr></table>"
    )


def shell(title: str, preheader: str, inner_html: str, accent: str = SKY) -> str:
    """Envuelve el contenido en la plantilla de marca Keizo y devuelve el HTML completo."""
    safe_title = _esc(title)
    safe_pre = _esc(preheader)
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{safe_title}</title></head>
<body style="margin:0;padding:0;background-color:{BG};">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;">{safe_pre}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:{BG};padding:28px 12px;">
<tr><td align="center">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:100%;background-color:{CARD};border:1px solid {BORDER};border-radius:16px;overflow:hidden;">
  <tr><td bgcolor="{HEADER}" style="padding:22px 28px;border-bottom:1px solid {BORDER};">
    <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
      <td style="width:36px;height:36px;background-color:{SKY};border-radius:9px;text-align:center;vertical-align:middle;font-family:{FONT};font-size:19px;font-weight:800;color:#ffffff;">K</td>
      <td style="padding-left:12px;font-family:{FONT};font-size:19px;font-weight:700;letter-spacing:.3px;color:#ffffff;vertical-align:middle;">Keizo</td>
    </tr></table>
  </td></tr>
  <tr><td style="height:4px;background-color:{accent};font-size:0;line-height:0;">&nbsp;</td></tr>
  <tr><td style="padding:30px 28px 10px;">
    <h1 style="margin:0 0 18px;font-family:{FONT};font-size:21px;line-height:1.3;font-weight:800;color:#ffffff;">{safe_title}</h1>
    {inner_html}
  </td></tr>
  <tr><td style="padding:22px 28px 26px;border-top:1px solid {BORDER};">
    <p style="margin:0;font-family:{FONT};font-size:12.5px;line-height:1.6;color:{MUTED};">
      Keizo &middot; Protecci&oacute;n web 24/7. Este es un mensaje autom&aacute;tico; no hace falta responder.
    </p>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""
