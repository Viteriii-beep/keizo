"""Reconoce en qué está hecha una web (Shopify, WordPress, Wix…) con lo mismo que ve un navegador.

Sirve para darle a cada cliente las instrucciones exactas de su plataforma, sin preguntarle nada.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .checks import GENERATOR_RES
from .net import Page

# Cómo se protege cada tipo de web:
HOSTED = "hosted"  # la plataforma administra el servidor (no se instala nada)
PHP = "php"
PYTHON = "python"
NODE = "node"
OTHER = "other"


@dataclass(frozen=True, slots=True)
class Platform:
    key: str
    name: str
    kind: str

    @property
    def hosted(self) -> bool:
        return self.kind == HOSTED


PLATFORMS: dict[str, Platform] = {
    p.key: p
    for p in (
        Platform("shopify", "Shopify", HOSTED),
        Platform("wix", "Wix", HOSTED),
        Platform("squarespace", "Squarespace", HOSTED),
        Platform("webflow", "Webflow", HOSTED),
        Platform("tiendanube", "Tiendanube", HOSTED),
        Platform("blogger", "Blogger", HOSTED),
        Platform("wordpress", "WordPress", PHP),
        Platform("joomla", "Joomla", PHP),
        Platform("drupal", "Drupal", PHP),
        Platform("prestashop", "PrestaShop", PHP),
        Platform("magento", "Magento", PHP),
        Platform("laravel", "Laravel", PHP),
        Platform("php", "PHP", PHP),
        Platform("django", "Django", PYTHON),
        Platform("python", "Python", PYTHON),
        Platform("nextjs", "Next.js", NODE),
        Platform("nuxt", "Nuxt", NODE),
        Platform("ghost", "Ghost", NODE),
        Platform("node", "Node.js", NODE),
        Platform("aspnet", "ASP.NET", OTHER),
        Platform("web", "Web", OTHER),
    )
}
GENERIC = PLATFORMS["web"]
PYTHON_SERVERS = ("uvicorn", "gunicorn", "hypercorn", "waitress", "werkzeug", "daphne", "granian")


@dataclass(frozen=True, slots=True)
class _Signals:
    headers: dict[str, str]
    body: str
    generator: str
    cookies: str

    @property
    def server(self) -> str:
        return self.headers.get("server", "")

    @property
    def powered(self) -> str:
        return self.headers.get("x-powered-by", "")

    def header_starts(self, prefix: str) -> bool:
        return any(name.startswith(prefix) for name in self.headers)


def _signals(page: Page) -> _Signals:
    text = page.text
    generator = next((m.group(1).strip() for rx in GENERATOR_RES if (m := rx.search(text))), "")
    cookies = " ".join(raw.split("=", 1)[0].strip() for raw in page.headers.get_list("set-cookie"))
    return _Signals(
        headers={key.lower(): value.lower() for key, value in page.headers.items()},
        body=text.lower(),
        generator=generator.lower(),
        cookies=cookies.lower(),
    )


# El orden importa: primero las plataformas cerradas, luego los CMS y al final el lenguaje del servidor.
RULES: tuple[tuple[str, Callable[[_Signals], bool]], ...] = (
    ("shopify", lambda s: "x-shopid" in s.headers or s.header_starts("x-shopify") or "cdn.shopify.com" in s.body),
    ("wix", lambda s: "x-wix-request-id" in s.headers or "static.wixstatic.com" in s.body or s.generator.startswith("wix")),
    ("squarespace", lambda s: "squarespace" in s.server or "static1.squarespace.com" in s.body),
    ("webflow", lambda s: "data-wf-site=" in s.body or s.generator.startswith("webflow")),
    ("tiendanube", lambda s: "tiendanube" in s.body or "nuvemshop" in s.body),
    ("blogger", lambda s: s.generator == "blogger" or "www.blogger.com/static" in s.body),
    ("wordpress", lambda s: s.generator.startswith("wordpress") or "/wp-content/" in s.body or "/wp-includes/" in s.body),
    ("joomla", lambda s: s.generator.startswith("joomla")),
    ("drupal", lambda s: s.generator.startswith("drupal") or "x-drupal-cache" in s.headers),
    ("prestashop", lambda s: s.generator.startswith("prestashop") or "var prestashop" in s.body),
    ("magento", lambda s: s.header_starts("x-magento") or "mage/cookies" in s.body),
    ("ghost", lambda s: s.generator.startswith("ghost")),
    ("nextjs", lambda s: "next.js" in s.powered or "x-nextjs-cache" in s.headers or "/_next/static/" in s.body),
    ("nuxt", lambda s: "/_nuxt/" in s.body or "window.__nuxt__" in s.body),
    ("laravel", lambda s: "laravel_session" in s.cookies),
    ("django", lambda s: "csrftoken" in s.cookies or "django" in s.server),
    ("python", lambda s: any(name in s.server for name in PYTHON_SERVERS)),
    ("aspnet", lambda s: "asp.net" in s.powered or "x-aspnet-version" in s.headers),
    ("php", lambda s: "php" in s.powered or "phpsessid" in s.cookies),
    ("node", lambda s: "express" in s.powered),
)


def detect_platform(page: Page) -> Platform:
    signals = _signals(page)
    for key, matches in RULES:
        if matches(signals):
            return PLATFORMS[key]
    return GENERIC


def platform_for(key: str | None) -> Platform | None:
    """La plataforma guardada de un sitio (None si todavía no la conocemos)."""
    return PLATFORMS.get(key or "")
