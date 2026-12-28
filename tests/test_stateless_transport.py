import importlib.util
import json
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from connector_tokens import ConnectorTokenStore, hash_token
from test_app_smoke import CLIENT, EXPECTED_TOOLS

ACCEPT = "application/json, text/event-stream"
OLD_SESSION = "0123456789abcdef0123456789abcdef"


@pytest.fixture()
def client(main_module):
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


def rpc(client, token, method="tools/list", params=None, session=None):
    headers = {"Accept": ACCEPT}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if session is not None:
        headers["Mcp-Session-Id"] = session
    body = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        body["params"] = params
    return client.post("/", json=body, headers=headers)


def result(response):
    assert response.status_code == 200, response.text
    if response.headers["content-type"].startswith("text/event-stream"):
        data = [line[5:] for line in response.text.splitlines() if line.startswith("data:")]
        return json.loads(data[-1])["result"]
    return response.json()["result"]


def fresh_main():
    """A second copy of the app, as after a process restart (same fake database)."""
    path = Path(__file__).resolve().parent.parent / "main.py"
    spec = importlib.util.spec_from_file_location("main_restarted", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_tools_list_needs_no_session_id(client, main_module):
    token = main_module.CONNECTOR_STORE.issue("test-client")["access_token"]
    r = rpc(client, token)
    assert {t["name"] for t in result(r)["tools"]} == EXPECTED_TOOLS
    assert "mcp-session-id" not in r.headers


def test_tokens_and_requests_survive_restart(main_module):
    issued = main_module.CONNECTOR_STORE.issue("test-client")
    restarted = fresh_main()
    with TestClient(restarted.app) as c:
        for session in (OLD_SESSION, None):
            r = rpc(c, issued["access_token"], session=session)
            assert len(result(r)["tools"]) == 12
        r = c.post("/oauth/token", data={
            "grant_type": "refresh_token", "refresh_token": issued["refresh_token"], **CLIENT,
        })
        assert r.status_code == 200


def test_initialize_then_tool_call_without_session_id(client, main_module, monkeypatch):
    async def fake_request(endpoint, params=None):
        return {"endpoint": endpoint}

    monkeypatch.setattr(main_module, "make_oura_request", fake_request)
    token = main_module.CONNECTOR_STORE.issue("test-client")["access_token"]
    init = result(rpc(client, token, "initialize", {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    }))
    assert "serverInfo" in init
    called = result(rpc(client, token, "tools/call", {"name": "get_personal_info", "arguments": {}}))
    assert "personal_info" in called["content"][0]["text"]


@pytest.mark.parametrize("case", ["missing", "unknown", "expired", "revoked"])
def test_auth_enforced_on_every_request(client, main_module, case):
    store = main_module.CONNECTOR_STORE
    issued = store.issue("test-client")
    token = issued["access_token"]
    assert rpc(client, token, session=OLD_SESSION).status_code == 200
    if case == "missing":
        token = None
    elif case == "unknown":
        token = "not-a-token"
    elif case == "expired":
        store._access[hash_token(token)]["expires_at"] = 0
    else:
        store.refresh(issued["refresh_token"], "test-client")
        store.refresh(issued["refresh_token"], "test-client")
    for session in (OLD_SESSION, None):
        r = rpc(client, token, session=session)
        assert r.status_code == 401
        assert "resource_metadata" in r.headers["www-authenticate"]


def test_endpoints_recover_after_failed_load(client, main_module, monkeypatch):
    saved = {}
    stored = ConnectorTokenStore(save=saved.update).issue("test-client")
    broken = [True]
    now = [time.time()]

    def load():
        if broken[0]:
            raise RuntimeError("down")
        return saved

    store = ConnectorTokenStore(load=load, save=lambda s: None, now=lambda: now[0], warn=lambda m: None)
    monkeypatch.setattr(main_module, "CONNECTOR_STORE", store)
    refresh = {"grant_type": "refresh_token", "refresh_token": stored["refresh_token"], **CLIENT}

    r = client.post("/oauth/token", data=refresh)
    assert (r.status_code, r.json()) == (503, {"error": "temporarily_unavailable"})
    assert r.headers["cache-control"] == "no-store"
    assert rpc(client, stored["access_token"]).status_code == 401

    broken[0] = False
    now[0] += 10
    # verifying the access token is enough to trigger the retry
    assert rpc(client, stored["access_token"]).status_code == 200
    assert client.post("/oauth/token", data=refresh).status_code == 200


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("authorization", [None, "Basic dXNlcjpwYXNz", "Bearer not-a-token"])
def test_get_and_head_challenge_like_post(client, method, authorization):
    headers = {"Accept": ACCEPT}
    if authorization:
        headers["Authorization"] = authorization
    post = client.post("/", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=headers)
    r = client.request(method, "/", headers=headers)
    assert r.status_code == post.status_code == 401
    assert "resource_metadata" in r.headers["www-authenticate"]
    assert r.headers["www-authenticate"] == post.headers["www-authenticate"]


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_authenticated_get_and_head_are_not_allowed(client, main_module, method):
    token = main_module.CONNECTOR_STORE.issue("test-client")["access_token"]
    r = client.request(method, "/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 405
    assert r.headers["allow"] == "POST"


def test_unauthenticated_delete_is_challenged(client):
    r = client.delete("/")
    assert r.status_code == 401
    assert "resource_metadata" in r.headers["www-authenticate"]


@pytest.mark.parametrize("method", ["PUT", "PATCH", "OPTIONS", "DELETE", "PROPFIND"])
def test_every_405_at_the_mcp_endpoint_allows_post(client, main_module, method):
    token = main_module.CONNECTOR_STORE.issue("test-client")["access_token"]
    r = client.request(method, "/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 405
    assert r.headers.get_list("allow") == ["POST"]
