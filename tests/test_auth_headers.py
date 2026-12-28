import pytest
from starlette.testclient import TestClient


@pytest.fixture()
def client(main_module):
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


@pytest.mark.parametrize("method,path,status", [
    ("GET", "/auth/login", 200),
    ("HEAD", "/auth/login", 200),
    ("PUT", "/auth/login", 405),
    ("POST", "/auth/callback", 405),
    ("GET", "/auth/login/", 307),
    ("GET", "/auth", 404),
    ("GET", "/auth/unknown", 404),
])
def test_every_auth_response_has_security_headers(client, main_module, method, path, status):
    r = client.request(method, path)
    assert r.status_code == status
    for name, value in main_module.NO_STORE.items():
        assert r.headers.get_list(name) == [value]


def test_other_paths_are_unchanged(client):
    assert "x-frame-options" not in client.get("/healthz").headers
