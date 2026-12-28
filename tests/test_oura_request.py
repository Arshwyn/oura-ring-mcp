import asyncio
import types

import pytest


def fake_oura(monkeypatch, main_module, get):
    """Replace the HTTP client used for data requests and stub the token row."""
    calls = []

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def get(self, *args, **kwargs):
            calls.append(1)
            return get()

    monkeypatch.setattr(main_module, "httpx", types.SimpleNamespace(AsyncClient=Client))
    monkeypatch.setattr(main_module, "load_tokens", lambda: {"access_token": "a", "refresh_token": "r"})
    return calls


def request(main_module):
    return asyncio.run(main_module.make_oura_request("personal_info"))


def test_second_401_is_logged_and_not_refreshed_again(main_module, monkeypatch, capsys):
    refreshes = []

    async def refresh(_):
        refreshes.append(1)
        return "new"

    calls = fake_oura(monkeypatch, main_module, lambda: types.SimpleNamespace(status_code=401, text="x"))
    monkeypatch.setattr(main_module, "refresh_access_token", refresh)

    assert request(main_module) == {"error": main_module.RECONNECT_MESSAGE}
    assert len(calls) == 2 and len(refreshes) == 1
    assert "Token retry failed: status 401" in capsys.readouterr().out
