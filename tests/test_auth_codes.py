import pytest
from starlette.testclient import TestClient

REDIRECT = "https://claude.example.test/callback"


@pytest.fixture()
def client(main_module):
    main_module.AUTH_CODES.clear()
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


def authorize(client, challenge="c" * 43):
    return client.get("/oauth/authorize", params={
        "client_id": "test-client", "redirect_uri": REDIRECT,
        "code_challenge": challenge, "code_challenge_method": "S256",
    })


def code_of(response):
    return response.headers["location"].split("code=")[1]


def test_expired_codes_are_purged(client, main_module):
    old = code_of(authorize(client))
    main_module.AUTH_CODES[old]["expires_at"] = 0
    new = code_of(authorize(client))
    assert list(main_module.AUTH_CODES) == [new]


def test_pending_codes_are_capped_oldest_first(client, main_module, monkeypatch):
    monkeypatch.setattr(main_module, "MAX_PENDING_AUTH_CODES", 3)
    codes = [code_of(authorize(client)) for _ in range(5)]
    assert list(main_module.AUTH_CODES) == codes[-3:]


@pytest.mark.parametrize("length,status", [(128, 307), (129, 400)])
def test_code_challenge_length_is_bounded(client, main_module, length, status):
    assert authorize(client, "c" * length).status_code == status
    assert len(main_module.AUTH_CODES) == (1 if status == 307 else 0)
