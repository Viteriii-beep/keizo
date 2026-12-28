"""En teléfonos: barra de opciones abajo y pestañas dentro de cada web."""

import re


def test_phone_navigation(browser):
    home = browser.get("/").text
    assert 'class="tabbar"' in home and 'href="/entrar"' in home
    browser.post("/registro", data={"email": "telefono@example.com", "password": "una-clave-segura-123"})
    site = browser.post("/panel/sitios", data={"domain": "telefono-pruebas.com"}).text
    bar = site.split('class="tabbar"')[1]
    assert "Mis sitios" in bar and "Mi plan" in bar and "Entrar" not in bar.split("</nav>")[0]
    # Cada pestaña lleva a una parte que existe, y ninguna parte queda sin pestaña.
    tabs = dict(re.findall(r'href="#([\w-]+)" data-tab-to="(\w+)"', site))
    assert "vivo" in tabs.values()
    assert all(f'id="{target}"' in site for target in tabs)
    parts = {name for value in re.findall(r'data-tab="([^"]+)"', site) for name in value.split()}
    assert set(tabs.values()) <= parts
