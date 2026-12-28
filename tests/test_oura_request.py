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

    monkeypatch.setattr(main_module, "REFUSED_AFTER_REFRESH", {})
    monkeypatch.setattr(main_module, "load_tokens", lambda: {"access_token": "new" if refreshes else "a", "refresh_token": "r"})
    assert request(main_module) == {"error": main_module.permission_message()}
    assert len(calls) == 2 and len(refreshes) == 1
    # the same fresh token is not refreshed again for this endpoint
    assert request(main_module) == {"error": main_module.permission_message()}
    assert len(calls) == 3 and len(refreshes) == 1
    assert "Token retry failed: status 401" in capsys.readouterr().out


def boom():
    raise RuntimeError("upstream detail")


@pytest.mark.parametrize("get,message", [
    (lambda: types.SimpleNamespace(status_code=500, text="upstream detail"), "API Error 500"),
    (boom, "Request to Oura failed"),
])
def test_failures_return_no_upstream_text(main_module, monkeypatch, capsys, get, message):
    fake_oura(monkeypatch, main_module, get)
    assert request(main_module) == {"error": message}
    assert "upstream detail" not in capsys.readouterr().out


@pytest.mark.parametrize("name,args", [("save_tokens", ({},)), ("load_tokens", ())])
def test_token_row_errors_log_the_type_only(main_module, monkeypatch, capsys, name, args):
    def table(_):
        raise RuntimeError("upstream detail")

    monkeypatch.setattr(main_module, "supabase", types.SimpleNamespace(table=table))
    getattr(main_module, name)(*args)
    output = capsys.readouterr().out
    assert "RuntimeError" in output and "upstream detail" not in output


@pytest.mark.parametrize("scope,named", [("stress", True), ("extapi:heart_health", True), ("upstream_detail", False)])
def test_missing_permission_is_reported_without_refreshing(main_module, monkeypatch, scope, named):
    async def refresh(_):
        raise AssertionError("must not refresh")

    body = '{"detail": "Token is not authorized access %s scope."}' % scope
    calls = fake_oura(monkeypatch, main_module, lambda: types.SimpleNamespace(status_code=401, text=body))
    monkeypatch.setattr(main_module, "refresh_access_token", refresh)

    error = request(main_module)["error"]

    assert "did not allow" in error and "expired" not in error
    assert (scope.split(":")[-1] in error) is named
    assert len(calls) == 1


def test_forbidden_is_not_reported_as_expired(main_module, monkeypatch):
    fake_oura(monkeypatch, main_module, lambda: types.SimpleNamespace(status_code=403, text="upstream detail"))
    error = request(main_module)["error"]
    assert "403" in error and "upstream detail" not in error
