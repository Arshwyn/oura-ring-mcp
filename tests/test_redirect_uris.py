import pytest
from starlette.testclient import TestClient

from conftest import pkce_pair
from redirect_uris import DEFAULT_MCP_REDIRECT_URI, parse_mcp_redirect_uris

FIRST = "https://claude.example.test/callback"
SECOND = "https://second.example.test/callback"
CLIENT = {"client_id": "test-client", "client_secret": "test-secret"}
SENTINEL = "sentinel-secret-value"


@pytest.fixture()
def client(main_module):
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


def authorize(client, uri, challenge=None, state=None):
    params = {"client_id": "test-client", "redirect_uri": uri}
    if challenge:
        params.update(code_challenge=challenge, code_challenge_method="S256")
    if state:
        params["state"] = state
    return client.get("/oauth/authorize", params=params)


def exchange(client, code, uri, verifier=None):
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": uri, **CLIENT}
    if verifier:
        data["code_verifier"] = verifier
    return client.post("/oauth/token", data=data)


def code_from(response):
    return response.headers["location"].split("code=")[1].split("&")[0]


def test_module_loaded_both_uris(main_module):
    assert main_module.MCP_REDIRECT_URIS_ALLOWED == {FIRST, SECOND}


@pytest.mark.parametrize("uri", [FIRST, SECOND])
def test_allowed_uri_full_exchange(client, uri):
    verifier, challenge = pkce_pair()
    r = authorize(client, uri, challenge, state="xyz")
    assert r.status_code in (302, 307)
    location = r.headers["location"]
    assert location.startswith(uri + "?code=") and location.endswith("&state=xyz")
    assert exchange(client, code_from(r), uri, verifier).status_code == 200


def test_unlisted_uri_rejected(client):
    r = authorize(client, "https://other.example.test/callback")
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_request"
    assert "location" not in r.headers


def test_missing_uri_rejected(client):
    r = client.get("/oauth/authorize", params={"client_id": "test-client"})
    assert r.status_code == 400


@pytest.mark.parametrize("uri", [
    FIRST + "/",
    "https://CLAUDE.example.test/callback",
    "https://claude.example.test/call",
    "https://claude.example.test",
    FIRST + "?x=1",
])
def test_near_miss_rejected(client, uri):
    r = authorize(client, uri)
    assert r.status_code == 400
    assert "location" not in r.headers


def test_token_mismatched_uri_rejected(client):
    r = authorize(client, FIRST)
    code = code_from(r)
    bad = exchange(client, code, "https://other.example.test/callback")
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_grant"


def test_code_for_a_not_exchangeable_with_allowed_b(client):
    r = authorize(client, FIRST)
    code = code_from(r)
    bad = exchange(client, code, SECOND)
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_grant"


def test_backward_compat_single():
    assert parse_mcp_redirect_uris("https://a.example.com/cb", None) == {"https://a.example.com/cb"}
    assert parse_mcp_redirect_uris("https://a.example.com/cb", "") == {"https://a.example.com/cb"}


@pytest.mark.parametrize("single,multi", [(None, None), ("", ""), ("  ", " , ,"), (None, "  ")])
def test_default_when_neither_set(single, multi):
    assert parse_mcp_redirect_uris(single, multi) == {DEFAULT_MCP_REDIRECT_URI}


def test_only_multi_has_no_default():
    assert parse_mcp_redirect_uris(None, "https://b.example.com/cb") == {"https://b.example.com/cb"}


def test_union_dedup_trim():
    result = parse_mcp_redirect_uris(
        "https://a.example.com/cb", " https://a.example.com/cb , ,https://b.example.com/cb,"
    )
    assert result == {"https://a.example.com/cb", "https://b.example.com/cb"}


@pytest.mark.parametrize("uri", [
    "http://localhost/cb",
    "http://127.0.0.1:8080/cb",
    "https://localhost/cb",
])
def test_localhost_accepted(uri):
    assert parse_mcp_redirect_uris(None, uri) == {uri}


@pytest.mark.parametrize("uri,problem", [
    ("http://app.example.com/cb", "http is only allowed"),
    ("http://localhost.example.com/cb", "http is only allowed"),
    ("https://*.example.com/cb", "wildcard"),
    ("https://app.example.com/*", "wildcard"),
    ("https://app.example.com/cb#frag", "fragment"),
    ("https://user@app.example.com/cb", "userinfo"),
    (f"https://user:{SENTINEL}@app.example.com/cb", "userinfo"),
    ("https:///cb", "no host"),
    ("ftp://app.example.com/cb", "scheme"),
    ("javascript:alert(1)", "scheme"),
    ("not a url", "scheme"),
])
@pytest.mark.parametrize("var", ["single", "multi"])
def test_invalid_entries_fail(uri, problem, var):
    args = (uri, None) if var == "single" else (None, f"https://ok.example.com/cb,{uri}")
    with pytest.raises(ValueError) as exc:
        parse_mcp_redirect_uris(*args)
    message = str(exc.value)
    assert problem in message
    assert SENTINEL not in message
    assert ("MCP_REDIRECT_URI:" if var == "single" else "MCP_REDIRECT_URIS:") in message


@pytest.mark.parametrize("uri", [
    "https://client.example.com:abc/cb",
    "https://client.example.com:70000/cb",
])
@pytest.mark.parametrize("var", ["single", "multi"])
def test_invalid_port_fails(uri, var):
    args = (uri, None) if var == "single" else (None, uri)
    name = "MCP_REDIRECT_URI:" if var == "single" else "MCP_REDIRECT_URIS:"
    with pytest.raises(ValueError, match=name):
        parse_mcp_redirect_uris(*args)


@pytest.mark.parametrize("uri", [
    "https://client.example.com/cb",
    "https://client.example.com:8443/cb",
])
def test_valid_or_absent_port_accepted(uri):
    assert parse_mcp_redirect_uris(uri, None) == {uri}
