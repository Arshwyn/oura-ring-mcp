import types

import pytest
from starlette.testclient import TestClient

from auth_link import COOKIE_NAME


@pytest.fixture()
def client(main_module):
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


def fake_oura(monkeypatch, main_module, status=200, error=None):
    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def post(self, *_, **__):
            if error:
                raise error
            return types.SimpleNamespace(status_code=status, text="nope", json=lambda: {"access_token": "a"})

    monkeypatch.setattr(main_module, "httpx", types.SimpleNamespace(AsyncClient=FakeClient))
    monkeypatch.setattr(main_module, "save_tokens", lambda tokens: None)


def assert_cookie_expired(response):
    cookie = response.headers["set-cookie"].lower()
    assert cookie.startswith(f'{COOKIE_NAME}=""')
    assert "max-age=0" in cookie and "path=/auth" in cookie
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("params,oura,status,body", [
    ({}, {}, 400, {"error": "No code received"}),
    ({"code": "c"}, {}, 200, {"message": "Login Successful!"}),
    ({"code": "c"}, {"status": 403}, 403, {"error": "Token exchange failed (403)"}),
    ({"code": "c"}, {"error": RuntimeError("boom")}, 500, {"error": "Auth failed. Start again at /auth/login."}),
])
def test_callback_expires_state_cookie(client, main_module, monkeypatch, params, oura, status, body):
    fake_oura(monkeypatch, main_module, **oura)
    state = main_module.LINK_STATES.issue()
    r = client.get("/auth/callback", params={"state": state, **params},
                   headers={"cookie": f"{COOKIE_NAME}={state}"})
    assert r.status_code == status and r.json() == body
    assert_cookie_expired(r)


def test_callback_invalid_state_expires_cookie(client):
    r = client.get("/auth/callback", params={"state": "nope"})
    assert r.status_code == 400
    assert_cookie_expired(r)
