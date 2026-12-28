from urllib.parse import parse_qs, urlsplit

import pytest
from starlette.testclient import TestClient

import auth_link
from auth_link import COOKIE_NAME, LinkStateStore, secret_matches


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_states_are_unique_and_long():
    store = LinkStateStore()
    states = {store.issue() for _ in range(50)}
    assert len(states) == 50
    assert all(len(s) >= 43 for s in states)


def test_consume_is_single_use():
    store = LinkStateStore()
    s = store.issue()
    assert store.consume(s, s) is True
    assert store.consume(s, s) is False


def test_missing_and_mismatch_rejected():
    store = LinkStateStore()
    s = store.issue()
    assert store.consume(None, s) is False
    assert store.consume("", "") is False
    assert store.consume("unknown", "unknown") is False
    assert store.consume(s, s) is True


@pytest.mark.parametrize("cookie", [None, "", "other"])
def test_presented_state_is_used_up_by_a_bad_cookie(cookie):
    store = LinkStateStore()
    s = store.issue()
    assert store.consume(s, cookie) is False
    assert store.consume(s, s) is False


def test_expired_rejected():
    clock = Clock()
    store = LinkStateStore(ttl=10, clock=clock)
    s = store.issue()
    clock.now = 11
    assert store.consume(s, s) is False


def test_pending_is_bounded():
    store = LinkStateStore(max_pending=3)
    first = store.issue()
    for _ in range(3):
        store.issue()
    assert store.consume(first, first) is False


def test_secret_matches():
    assert secret_matches("abc", "abc")
    assert not secret_matches("abd", "abc")
    assert not secret_matches("", "")
    assert not secret_matches(None, "abc")
    assert not secret_matches("abc", None)


@pytest.fixture()
def client(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "WRONG_SECRET_DELAY_SECONDS", 0)
    monkeypatch.setattr(main_module, "LINK_STATES", LinkStateStore())
    with TestClient(main_module.app, follow_redirects=False, base_url="https://mcp.example.test") as c:
        yield c


@pytest.fixture()
def exchanges(main_module, monkeypatch):
    calls = []

    class Resp:
        status_code = 200
        text = ""

        def json(self):
            return {"access_token": "a", "refresh_token": "r"}

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, data=None, **kw):
            calls.append((url, data))
            return Resp()

    monkeypatch.setattr(main_module.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    return calls


def start_flow(client):
    r = client.post("/auth/login", data={"secret": "test-secret"})
    assert r.status_code == 303
    state = r.headers["location"].split("state=")[1].split("&")[0]
    return r, state


def test_login_form_has_no_side_effects(client):
    r = client.get("/auth/login")
    assert r.status_code == 200
    assert 'type="password"' in r.text
    assert "set-cookie" not in r.headers
    assert "location" not in r.headers


@pytest.mark.parametrize("data", [{}, {"secret": ""}, {"secret": "wrong"}])
def test_login_rejects_bad_secret(client, data):
    r = client.post("/auth/login", data=data)
    assert r.status_code == 403
    assert "set-cookie" not in r.headers
    assert "location" not in r.headers


def test_login_success_sets_cookie_and_state(client):
    r, state = start_flow(client)
    assert r.headers["location"].startswith("https://cloud.ouraring.com/oauth/authorize?")
    cookie = r.headers["set-cookie"]
    assert f"{COOKIE_NAME}={state}" in cookie
    for attr in ("HttpOnly", "Secure", "SameSite=lax", "Path=/auth"):
        assert attr.lower() in cookie.lower()
    _, state2 = start_flow(client)
    assert state != state2


def test_callback_success_stores_tokens(client, exchanges, fake_db):
    _, state = start_flow(client)
    r = client.get("/auth/callback", params={"code": "c1", "state": state})
    assert r.status_code == 200
    assert len(exchanges) == 1
    assert fake_db.rows["oura"] == {"access_token": "a", "refresh_token": "r"}


def test_callback_rejections_do_not_exchange(client, exchanges):
    _, state = start_flow(client)
    # missing state
    assert client.get("/auth/callback", params={"code": "c"}).status_code == 400
    # mismatched state
    assert client.get("/auth/callback", params={"code": "c", "state": "nope"}).status_code == 400
    # cookie removed (different browser)
    client.cookies.clear()
    assert client.get("/auth/callback", params={"code": "c", "state": state}).status_code == 400
    assert exchanges == []


def test_callback_replay_rejected(client, exchanges):
    _, state = start_flow(client)
    assert client.get("/auth/callback", params={"code": "c", "state": state}).status_code == 200
    client.cookies.set(COOKIE_NAME, state, path="/auth")
    assert client.get("/auth/callback", params={"code": "c", "state": state}).status_code == 400
    assert len(exchanges) == 1


def test_callback_expired_rejected(main_module, monkeypatch, exchanges):
    clock = Clock()
    monkeypatch.setattr(main_module, "LINK_STATES", LinkStateStore(ttl=10, clock=clock))
    monkeypatch.setattr(main_module, "WRONG_SECRET_DELAY_SECONDS", 0)
    with TestClient(main_module.app, follow_redirects=False, base_url="https://mcp.example.test") as c:
        r = c.post("/auth/login", data={"secret": "test-secret"})
        state = r.headers["location"].split("state=")[1].split("&")[0]
        clock.now = 11
        assert c.get("/auth/callback", params={"code": "c", "state": state}).status_code == 400
    assert exchanges == []


REQUIRED_HEADERS = {
    "x-frame-options": "DENY",
    "content-security-policy": "frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}


def _form(client):
    return client.get("/auth/login")


def _wrong_secret(client):
    return client.post("/auth/login", data={"secret": "wrong"})


def _malformed_form(client):
    return client.post(
        "/auth/login", content=b"x", headers={"content-type": "multipart/form-data"}
    )


def _good_login(client):
    return client.post("/auth/login", data={"secret": "test-secret"})


def _bad_state(client):
    return client.get("/auth/callback", params={"code": "c", "state": "nope"})


def _no_code(client):
    _, state = start_flow(client)
    return client.get("/auth/callback", params={"state": state})


def _success(client):
    _, state = start_flow(client)
    return client.get("/auth/callback", params={"code": "c", "state": state})


def _exchange_failure(client):
    _, state = start_flow(client)
    return client.get("/auth/callback", params={"code": "c", "state": state})


def _exception(client):
    _, state = start_flow(client)
    return client.get("/auth/callback", params={"code": "c", "state": state})


@pytest.mark.parametrize("outcome,status", [
    (_form, 200),
    (_wrong_secret, 403),
    (_malformed_form, 400),
    (_good_login, 303),
    (_bad_state, 400),
    (_no_code, 400),
    (_success, 200),
    (_exchange_failure, 400),
    (_exception, 500),
])
def test_every_link_flow_response_carries_security_headers(
    client, main_module, monkeypatch, outcome, status
):
    if outcome is _exchange_failure:
        class Bad:
            status_code = 400
            text = "upstream error"

        class FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *a, **k):
                return Bad()

        monkeypatch.setattr(main_module.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    elif outcome is _exception:
        class Boom:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *a, **k):
                raise RuntimeError("boom")

        monkeypatch.setattr(main_module.httpx, "AsyncClient", lambda *a, **k: Boom())
    elif outcome is _success:
        class Ok:
            status_code = 200
            text = ""

            def json(self):
                return {"access_token": "a", "refresh_token": "r"}

        class FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *a, **k):
                return Ok()

        monkeypatch.setattr(main_module.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    r = outcome(client)
    assert r.status_code == status
    for name, value in REQUIRED_HEADERS.items():
        assert r.headers[name] == value, name


def test_link_requests_the_ring_configuration_scope(client):
    r, _ = start_flow(client)
    scopes = parse_qs(urlsplit(r.headers["location"]).query)["scope"][0].split()
    assert "ring_configuration" in scopes


def requested_scopes(client, **form):
    r = client.post("/auth/login", data={"secret": "test-secret", **form})
    return set(parse_qs(urlsplit(r.headers["location"]).query)["scope"][0].split())


def test_link_uses_the_published_names_for_spo2_and_tags(client):
    scopes = requested_scopes(client)
    assert {"spo2", "tag"} <= scopes
    assert not {"spo2Daily", "enhanced_tag"} & scopes


def test_link_asks_for_everything_unless_told_otherwise(client, main_module):
    published = set(main_module.OURA_PUBLISHED_SCOPES)
    assert "heart_health" in published
    assert requested_scopes(client) == published | {"ring_configuration", "stress"}
    assert requested_scopes(client, published_only="on") == published


def test_refused_authorization_keeps_the_stored_tokens(client, exchanges, fake_db, capsys):
    fake_db.rows["oura"] = {"access_token": "kept"}
    _, state = start_flow(client)
    r = client.get("/auth/callback", params={"error": "invalid_scope", "state": state})
    assert r.status_code == 400 and "unchanged" in r.json()["error"]
    assert exchanges == [] and fake_db.rows["oura"] == {"access_token": "kept"}
    assert "error='invalid_scope'" in capsys.readouterr().out
