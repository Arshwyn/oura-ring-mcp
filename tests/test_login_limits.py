from urllib.parse import urlencode

import pytest
from starlette.testclient import TestClient

FORM = {"content-type": "application/x-www-form-urlencoded"}


@pytest.fixture()
def client(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "WRONG_SECRET_DELAY_SECONDS", 0)
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


@pytest.mark.parametrize("chunked", [False, True])
def test_oversized_login_body_is_rejected(client, main_module, chunked):
    body = urlencode({"secret": "test-secret", "pad": "x" * main_module.MAX_LOGIN_BODY_BYTES}).encode()
    content = iter([body[:100], body[100:]]) if chunked else body
    r = client.post("/auth/login", content=content, headers=FORM)
    assert r.status_code == 413
    assert r.headers["cache-control"] == "no-store"
    assert "set-cookie" not in r.headers


@pytest.mark.parametrize("chunked", [False, True])
def test_normal_login_body_still_works(client, chunked):
    body = b"secret=test-secret"
    content = iter([body[:4], body[4:]]) if chunked else body
    r = client.post("/auth/login", content=content, headers=FORM)
    assert r.status_code == 303
