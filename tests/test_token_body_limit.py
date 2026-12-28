from urllib.parse import urlencode

import pytest
from starlette.testclient import TestClient

FORM = {"content-type": "application/x-www-form-urlencoded"}


@pytest.fixture()
def client(main_module):
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


@pytest.mark.parametrize("chunked", [False, True])
def test_oversized_token_body_is_rejected(client, main_module, chunked):
    body = urlencode({"grant_type": "authorization_code", "pad": "x" * main_module.MAX_TOKEN_BODY_BYTES}).encode()
    content = iter([body[:100], body[100:]]) if chunked else body
    r = client.post("/oauth/token", content=content, headers=FORM)
    assert r.status_code == 413
    assert r.headers["cache-control"] == "no-store"


def test_malformed_token_body_is_a_client_error(client):
    r = client.post("/oauth/token", content=b"x", headers={"content-type": "multipart/form-data"})
    assert r.status_code == 400 and r.json() == {"error": "invalid_request"}
