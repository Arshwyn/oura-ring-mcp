import asyncio
import types

import pytest
from starlette.testclient import TestClient

HOSTILE = "bad\r\nforged " + "x" * 300
CLIENT = {"client_id": "test-client", "client_secret": "test-secret"}
REDIRECT = "https://claude.example.test/callback"


@pytest.fixture()
def client(main_module):
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


def assert_one_safe_line(output, capped):
    lines = [line for line in output.split("\n") if "rejected" in line or "forged" in line]
    assert len(lines) == 1
    assert "\r" not in output
    assert repr(capped) in lines[0]
    assert "x" * 201 not in output


def capped(main_module):
    return main_module.cap_text(HOSTILE)


@pytest.mark.parametrize("params,error", [
    ({"client_id": HOSTILE}, "invalid_client"),
    ({"client_id": "test-client", "redirect_uri": HOSTILE}, "invalid_request"),
    ({"client_id": "test-client", "redirect_uri": REDIRECT, "code_challenge": "c",
      "code_challenge_method": HOSTILE}, "invalid_request"),
])
def test_authorize_rejection_logs_are_escaped(client, main_module, capsys, params, error):
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 400 and r.json()["error"] == error
    assert_one_safe_line(capsys.readouterr().out, capped(main_module))


@pytest.mark.parametrize("data,status,error", [
    ({"grant_type": HOSTILE, **CLIENT}, 400, "unsupported_grant_type"),
    ({"grant_type": "authorization_code", "client_id": HOSTILE}, 401, "invalid_client"),
    ({"grant_type": "refresh_token", "client_id": HOSTILE}, 401, "invalid_client"),
])
def test_token_rejection_logs_are_escaped(client, main_module, capsys, data, status, error):
    r = client.post("/oauth/token", data=data)
    assert r.status_code == status and r.json() == {"error": error}
    assert_one_safe_line(capsys.readouterr().out, capped(main_module))


def test_refresh_exception_log_is_one_line(main_module, monkeypatch, capsys):
    class ExpiredClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def get(self, *_, **__):
            return types.SimpleNamespace(status_code=401, text="")

    async def fail(_):
        raise RuntimeError(HOSTILE)

    monkeypatch.setattr(main_module, "httpx", types.SimpleNamespace(AsyncClient=ExpiredClient))
    monkeypatch.setattr(main_module, "load_tokens", lambda: {"access_token": "a", "refresh_token": "r"})
    monkeypatch.setattr(main_module, "refresh_access_token", fail)

    result = asyncio.run(main_module.make_oura_request("personal_info"))

    assert result["error"] == main_module.REQUEST_FAILED_MESSAGE
    output = capsys.readouterr().out
    lines = [line for line in output.split("\n") if "failed" in line or "forged" in line]
    assert lines == ["Token refresh failed: RuntimeError"]
    assert "\r" not in output


def test_redirect_mismatch_log_drops_the_query(client, capsys):
    r = client.get("/oauth/authorize", params={
        "client_id": "test-client",
        "redirect_uri": "https://other.example.test/cb?code=abc&state=def",
    })
    assert r.status_code == 400
    output = capsys.readouterr().out
    assert "received='https://other.example.test/cb'" in output
    assert "abc" not in output and "def'" not in output
