import httpx
import pytest
from starlette.testclient import TestClient


@pytest.fixture()
def client(main_module):
    with TestClient(main_module.app, base_url="https://mcp.example.test", follow_redirects=False) as c:
        yield c


def link_callback(client, main_module, monkeypatch, provider):
    state = main_module.LINK_STATES.issue()
    client.cookies.set("oura_link_state", state)
    real = httpx.AsyncClient
    monkeypatch.setattr(
        main_module.httpx, "AsyncClient", lambda: real(transport=httpx.MockTransport(provider))
    )
    return client.get("/auth/callback", params={"state": state, "code": "c"})


def test_exchange_failure_hides_provider_body(client, main_module, monkeypatch, capsys):
    def provider(request):
        return httpx.Response(400, json={"error": "invalid_grant", "trace": "provider-internal"})

    r = link_callback(client, main_module, monkeypatch, provider)
    assert r.status_code == 400
    assert r.json() == {"error": "Token exchange failed (400)"}
    log = capsys.readouterr().out
    assert "error='invalid_grant'" in log and "provider-internal" not in log


def test_exception_text_is_not_returned(client, main_module, monkeypatch, capsys):
    def provider(request):
        raise httpx.ConnectError("internal-detail", request=request)

    r = link_callback(client, main_module, monkeypatch, provider)
    assert r.status_code == 500
    assert r.json() == {"error": "Auth failed. Start again at /auth/login."}
    log = capsys.readouterr().out
    assert "ConnectError" in log and "internal-detail" not in log
