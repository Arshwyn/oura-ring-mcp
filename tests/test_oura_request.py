import asyncio
import types

import httpx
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
    assert request(main_module) == {"error": main_module.REFUSED_MESSAGE}
    assert len(calls) == 2 and len(refreshes) == 1
    # this endpoint does not refresh again for a while
    assert request(main_module) == {"error": main_module.REFUSED_MESSAGE}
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


def test_refused_endpoints_do_not_keep_each_other_refreshing(main_module, monkeypatch):
    refreshes = []

    async def refresh(_):
        refreshes.append(1)
        return f"token-{len(refreshes)}"

    fake_oura(monkeypatch, main_module, lambda: types.SimpleNamespace(status_code=401, text=""))
    monkeypatch.setattr(main_module, "refresh_access_token", refresh)
    monkeypatch.setattr(main_module, "REFUSED_AFTER_REFRESH", {})
    monkeypatch.setattr(
        main_module, "load_tokens",
        lambda: {"access_token": f"token-{len(refreshes)}", "refresh_token": "r"},
    )

    def call(endpoint):
        return asyncio.run(main_module.make_oura_request(endpoint))["error"]

    for endpoint in ["a", "b"] * 3:
        assert call(endpoint) == main_module.REFUSED_MESSAGE
    assert len(refreshes) == 2

    main_module.REFUSED_AFTER_REFRESH["a"] = 0  # the window has passed
    call("a")
    assert len(refreshes) == 3


@pytest.mark.parametrize("status,expired", [(400, True), (401, True), (429, False), (500, False), (None, False)])
def test_only_a_rejected_refresh_token_reads_as_expired(main_module, monkeypatch, status, expired):
    async def refresh(_):
        if status is None:
            raise OSError("network")
        raise main_module.TokenRefreshError(status, "summary")

    fake_oura(monkeypatch, main_module, lambda: types.SimpleNamespace(status_code=401, text=""))
    monkeypatch.setattr(main_module, "refresh_access_token", refresh)
    monkeypatch.setattr(main_module, "REFUSED_AFTER_REFRESH", {})

    expected = main_module.RECONNECT_MESSAGE if expired else main_module.REQUEST_FAILED_MESSAGE
    assert request(main_module) == {"error": expected}


def test_network_error_on_the_retry_does_not_read_as_expired(main_module, monkeypatch):
    responses = [types.SimpleNamespace(status_code=401, text="")]

    async def refresh(_):
        return "new"

    fake_oura(monkeypatch, main_module, lambda: responses.pop())  # the retry raises
    monkeypatch.setattr(main_module, "refresh_access_token", refresh)
    monkeypatch.setattr(main_module, "REFUSED_AFTER_REFRESH", {})

    assert request(main_module) == {"error": main_module.REQUEST_FAILED_MESSAGE}


def test_concurrent_calls_share_one_refresh(main_module, monkeypatch):
    row = {"access_token": "old", "refresh_token": "r1"}
    refreshes = []

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def get(self, url, headers=None, params=None):
            sent = headers["Authorization"]
            await asyncio.sleep(0.01)
            if sent == "Bearer old":
                return types.SimpleNamespace(status_code=401, text="")
            return types.SimpleNamespace(status_code=200, json=lambda: {"ok": True})

    async def refresh(token):
        refreshes.append(token)
        await asyncio.sleep(0.05)
        row.update(access_token="new", refresh_token="r2")
        return "new"

    monkeypatch.setattr(main_module, "httpx", types.SimpleNamespace(AsyncClient=Client))
    monkeypatch.setattr(main_module, "load_tokens", lambda: dict(row))
    monkeypatch.setattr(main_module, "refresh_access_token", refresh)
    monkeypatch.setattr(main_module, "REFRESH_LOCK", asyncio.Lock(), raising=False)

    async def both():
        return await asyncio.gather(*[main_module.make_oura_request("personal_info") for _ in range(2)])

    assert asyncio.run(both()) == [{"ok": True}, {"ok": True}]
    assert refreshes == ["r1"]


def test_relink_is_not_overwritten_by_a_refresh_in_flight(main_module, monkeypatch):
    row = {"access_token": "old", "refresh_token": "r1"}
    real_client = httpx.AsyncClient

    async def run():
        refreshing = asyncio.Event()

        class Client:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return False

            async def get(self, url, headers=None, params=None):
                status = 401 if headers["Authorization"] == "Bearer old" else 200
                return types.SimpleNamespace(status_code=status, text="", json=lambda: {"ok": True})

            async def post(self, url, data=None):
                name = "relinked"
                if data["grant_type"] == "refresh_token":
                    refreshing.set()
                    await asyncio.sleep(0.05)
                    name = "refreshed"
                body = {"access_token": name, "refresh_token": name}
                return types.SimpleNamespace(status_code=200, json=lambda: body)

        monkeypatch.setattr(main_module, "httpx", types.SimpleNamespace(AsyncClient=Client))
        monkeypatch.setattr(main_module, "load_tokens", lambda: dict(row))
        monkeypatch.setattr(main_module, "save_tokens", row.update)
        monkeypatch.setattr(main_module, "REFRESH_LOCK", asyncio.Lock())
        state = main_module.LINK_STATES.issue()
        transport = httpx.ASGITransport(app=main_module.app)
        async with real_client(transport=transport, base_url="https://mcp.example.test") as browser:
            call = asyncio.ensure_future(main_module.make_oura_request("personal_info"))
            await refreshing.wait()
            linked = await browser.get(
                "/auth/callback", params={"code": "c", "state": state},
                headers={"cookie": f"{main_module.COOKIE_NAME}={state}"},
            )
            await call
        assert linked.status_code == 200

    asyncio.run(run())
    assert row == {"access_token": "relinked", "refresh_token": "relinked"}
