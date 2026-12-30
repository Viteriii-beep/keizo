"""Lo que Google necesita para mostrar Keizo: icono, títulos, datos de marca y mapa del sitio."""

import json
import re

from app.routes.public import INDEXNOW_KEY


def test_google_ready(browser):
    icon = browser.get("/favicon.ico")
    assert icon.status_code == 200 and icon.content[:4] == b"\x00\x00\x01\x00"
    paths = [re.sub(r"https?://[^/]+", "", url) for url in re.findall(r"<loc>(.*?)</loc>", browser.get("/sitemap.xml").text)]
    assert "/" in paths and "/que-es-keizo" in paths and "/guias/seguridad-web-guatemala" in paths
    titles, descriptions = set(), set()
    for path in paths:
        page = browser.get(path)
        assert page.status_code == 200
        titles.add(re.search(r"<title>(.*?)</title>", page.text).group(1))
        descriptions.add(re.search(r'name="description" content="(.*?)"', page.text).group(1))
        data = json.loads(re.search(r'ld\+json">(.*?)</script>', page.text, re.S).group(1))
        assert {"WebSite", "Organization"} <= {item["@type"] for item in data["@graph"]}
    assert len(titles) == len(descriptions) == len(paths)


def test_indexnow_key(browser):
    page = browser.get(f"/{INDEXNOW_KEY}.txt")
    assert page.status_code == 200 and page.text == INDEXNOW_KEY


def test_unknown_guide_is_404(browser):
    assert browser.get("/guias/no-existe").status_code == 404
