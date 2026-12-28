import pytest
from starlette.testclient import TestClient

ORIGIN = "https://app.example.test"


@pytest.mark.parametrize("path", ["/", "/oauth/token"])
def test_cors_allows_authorization_header_without_credentials(main_module, path):
    with TestClient(main_module.app) as c:
        preflight = c.options(path, headers={
            "Origin": ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization, content-type",
        })
        actual = c.post(path, headers={"Origin": ORIGIN, "Cookie": "a=b"})
    assert preflight.status_code == 200
    assert "authorization" in preflight.headers["access-control-allow-headers"]
    for r in (preflight, actual):
        assert r.headers["access-control-allow-origin"] == "*"
        assert "access-control-allow-credentials" not in r.headers
