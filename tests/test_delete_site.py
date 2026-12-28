"""Eliminar una web del panel: borra todo lo suyo, y solo su dueño puede hacerlo."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.db import SessionLocal, utcnow
from app.main import app
from app.models import Site, SiteCheck

from .conftest import BROWSER_UA, signup, unique_domain


def _add(client) -> int:
    response = client.post("/panel/sitios", data={"domain": unique_domain()}, follow_redirects=False)
    return int(response.headers["location"].rsplit("/", 1)[1])


def _exists(site_id: int) -> bool:
    with SessionLocal() as db:
        return db.get(Site, site_id) is not None


def test_the_owner_deletes_a_site_with_its_history(user_client):
    site_id = _add(user_client)
    with SessionLocal() as db:
        db.add(SiteCheck(site_id=site_id, checked_at=utcnow(), ok=True))
        db.commit()
    url = f"/panel/sitios/{site_id}/eliminar"
    assert f'data-hold-delete="{url}"' in user_client.get("/panel").text
    assert user_client.post(url).json() == {"ok": True}
    assert not _exists(site_id)
    with SessionLocal() as db:
        assert db.scalar(select(func.count()).select_from(SiteCheck).where(SiteCheck.site_id == site_id)) == 0
    assert user_client.post(url).status_code == 404
    assert "data-hold-delete" not in user_client.get("/panel").text


def test_nobody_else_can_delete_it(user_client):
    site_id = _add(user_client)
    url = f"/panel/sitios/{site_id}/eliminar"
    with TestClient(app, headers={"user-agent": BROWSER_UA}) as other:
        other.post(url, follow_redirects=False)  # sin entrar a una cuenta
        assert _exists(site_id)
        signup(other)
        assert other.post(url).status_code == 404
    assert user_client.post(url, headers={"origin": "https://malo.example"}).status_code == 403
    assert _exists(site_id)
