"""Cookie contract for the cross-site Netlify -> Render topology.

The console is served from https://saas-monitoring.netlify.app and calls the API
directly at https://saas-monitoring.onrender.com, so the auth cookie travels
cross-site. A cross-site cookie is only usable when it is emitted with ``Secure``
and ``SameSite=None``: without ``Secure`` a browser rejects a ``SameSite=None``
cookie outright, and a ``SameSite=Lax`` cookie is never sent on a cross-site
XHR. Either way the HttpOnly session cookie stops working, and because the SPA
deliberately keeps the bearer token in memory only, the session can no longer be
restored after a reload.

These tests pin that contract so the deployed environment can be checked
against it.
"""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.database.mongodb import (
    close_mongo_connection,
    connect_to_mongo,
    db_client,
    ensure_indexes,
)
from app.main import app
from conftest import TEST_PASSWORD, create_user, csrf_headers


def _cookie(response, name):
    matches = [
        value
        for value in response.headers.get_list("set-cookie")
        if value.startswith(f"{name}=")
    ]
    assert matches, f"{name} cookie was not emitted"
    return matches[0]


def _attributes(set_cookie):
    """Parse the attributes of a Set-Cookie value (everything after the pair)."""
    attributes = {}
    for part in set_cookie.split(";")[1:]:
        part = part.strip()
        if "=" in part:
            key, value = part.split("=", 1)
            attributes[key.strip().lower()] = value.strip()
        else:
            attributes[part.lower()] = None
    return attributes


@pytest_asyncio.fixture
async def https_client():
    """ASGI client served over https://testserver.

    httpx, like a real browser, refuses to store ``Secure`` cookies for a
    non-https origin, so the cross-site topology has to be exercised over TLS.
    """
    assert settings.MONGO_DB_NAME.endswith("_test"), (
        "Refusing to run tests against a non-test database"
    )
    await connect_to_mongo()
    if db_client.client is not None:
        await db_client.client.drop_database(settings.MONGO_DB_NAME)
    await ensure_indexes()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="https://testserver") as client:
        yield client
    await close_mongo_connection()


@pytest.mark.asyncio
async def test_cross_site_cookies_are_secure_and_samesite_none(
    https_client, monkeypatch
):
    monkeypatch.setattr(settings, "COOKIE_SECURE", True)
    monkeypatch.setattr(settings, "COOKIE_SAMESITE", "none")

    await create_user("optb-user")
    response = await https_client.post(
        "/api/auth/login", data={"username": "optb-user", "password": TEST_PASSWORD}
    )
    assert response.status_code == 200, response.text

    access = _attributes(_cookie(response, "access_token"))
    assert "httponly" in access, access
    assert "secure" in access, access
    assert access.get("samesite", "").lower() == "none", access
    assert access.get("path") == "/", access

    csrf = _attributes(_cookie(response, "csrf_token"))
    assert "httponly" not in csrf, csrf
    assert "secure" in csrf, csrf
    assert csrf.get("samesite", "").lower() == "none", csrf


@pytest.mark.asyncio
async def test_cross_site_session_roundtrip_and_logout_clears_cookies(
    https_client, monkeypatch
):
    monkeypatch.setattr(settings, "COOKIE_SECURE", True)
    monkeypatch.setattr(settings, "COOKIE_SAMESITE", "none")

    await create_user("roundtrip-user")
    login = await https_client.post(
        "/api/auth/login",
        data={"username": "roundtrip-user", "password": TEST_PASSWORD},
    )
    assert login.status_code == 200, login.text

    # The session must be readable from the HttpOnly cookie alone, which is the
    # only credential available once the SPA is reloaded.
    me = await https_client.get("/api/auth/me")
    assert me.status_code == 200, me.text
    assert me.json()["user_id"] == "roundtrip-user"

    logout = await https_client.post(
        "/api/auth/logout", headers=csrf_headers(https_client)
    )
    assert logout.status_code == 200, logout.text

    # The clearing cookie must mirror the attributes of the cookie it replaces,
    # otherwise a browser may refuse it in the same cross-site context and keep
    # the session alive after logout.
    for name in ("access_token", "csrf_token"):
        clearing = _attributes(_cookie(logout, name))
        assert clearing.get("max-age") == "0" or "expires" in clearing, clearing
        assert "secure" in clearing, clearing
        assert clearing.get("samesite", "").lower() == "none", clearing

    after_logout = await https_client.get("/api/auth/me")
    assert after_logout.status_code == 401, after_logout.text


@pytest.mark.asyncio
async def test_hsts_is_emitted_only_when_cookie_secure(client, monkeypatch):
    """HSTS mirrors COOKIE_SECURE; this is the signal used to audit production."""
    monkeypatch.setattr(settings, "COOKIE_SECURE", False)
    insecure = await client.get("/health")
    assert insecure.status_code == 200
    assert "strict-transport-security" not in insecure.headers

    monkeypatch.setattr(settings, "COOKIE_SECURE", True)
    secure = await client.get("/health")
    assert secure.status_code == 200
    assert "strict-transport-security" in secure.headers


def test_render_blueprint_matches_same_origin_proxy_cookies():
    """Render Blueprint must keep Secure=true and SameSite=lax for Option A proxy."""
    from pathlib import Path
    import yaml

    blueprint_path = Path(__file__).resolve().parents[1] / "render.yaml"
    blueprint = yaml.safe_load(blueprint_path.read_text(encoding="utf-8"))
    env_vars = {
        item["key"]: item.get("value")
        for item in blueprint["services"][0]["envVars"]
    }
    assert env_vars["COOKIE_SECURE"] is True
    assert env_vars["COOKIE_SAMESITE"] == "lax"


@pytest.mark.asyncio
async def test_same_origin_proxy_cookies_are_secure_and_samesite_lax(
    https_client, monkeypatch
):
    monkeypatch.setattr(settings, "COOKIE_SECURE", True)
    monkeypatch.setattr(settings, "COOKIE_SAMESITE", "lax")

    await create_user("opta-user")
    login = await https_client.post(
        "/api/auth/login",
        data={"username": "opta-user", "password": TEST_PASSWORD},
    )
    assert login.status_code == 200, login.text

    access = _attributes(_cookie(login, "access_token"))
    assert "httponly" in access, access
    assert "secure" in access, access
    assert access.get("samesite", "").lower() == "lax", access

    csrf = _attributes(_cookie(login, "csrf_token"))
    assert "httponly" not in csrf, csrf
    assert "secure" in csrf, csrf
    assert csrf.get("samesite", "").lower() == "lax", csrf

    me = await https_client.get("/api/auth/me")
    assert me.status_code == 200, me.text
    assert me.json()["user_id"] == "opta-user"

    logout = await https_client.post(
        "/api/auth/logout", headers=csrf_headers(https_client)
    )
    assert logout.status_code == 200, logout.text
    for name in ("access_token", "csrf_token"):
        clearing = _attributes(_cookie(logout, name))
        assert clearing.get("max-age") == "0" or "expires" in clearing, clearing
        assert "secure" in clearing, clearing
        assert clearing.get("samesite", "").lower() == "lax", clearing

    after_logout = await https_client.get("/api/auth/me")
    assert after_logout.status_code == 401, after_logout.text
