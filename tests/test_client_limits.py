import pytest
from starlette.testclient import TestClient

from auth_link import FailureLimiter, client_network
from conftest import pkce_pair

HEADER = "x-client-address"
REDIRECT = "https://claude.example.test/callback"
NOISY = {HEADER: "192.0.2.1"}
OTHER = {HEADER: "192.0.2.2"}


@pytest.fixture()
def client(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "CLIENT_IP_HEADER", HEADER)
    monkeypatch.setattr(main_module, "FAILED_ATTEMPTS", FailureLimiter())
    monkeypatch.setattr(main_module, "WRONG_SECRET_DELAY_SECONDS", 0)
    monkeypatch.setattr(main_module, "AUTH_CODES", {})
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


def token(client, headers, secret="test-secret", **data):
    data = {"grant_type": "refresh_token", "refresh_token": "unknown", **data}
    return client.post(
        "/oauth/token", headers=headers,
        data={"client_id": "test-client", "client_secret": secret, **data},
    )


def authorize(client, headers, challenge=None):
    params = {"client_id": "test-client", "redirect_uri": REDIRECT}
    if challenge:
        params.update(code_challenge=challenge, code_challenge_method="S256")
    r = client.get("/oauth/authorize", params=params, headers=headers)
    return r.headers["location"].split("code=")[1].split("&")[0]


def test_one_clients_failures_do_not_block_another(client):
    for _ in range(3):
        assert token(client, NOISY, "wrong").status_code == 401
    blocked = token(client, NOISY)
    assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) > 0
    assert client.post("/auth/login", headers=NOISY, data={"secret": "test-secret"}).status_code == 429
    # invalid_grant: the other client's secret was checked and accepted
    assert token(client, OTHER).json() == {"error": "invalid_grant"}
    assert client.post("/auth/login", headers=OTHER, data={"secret": "test-secret"}).status_code == 303


def test_login_failures_count_towards_the_same_limit(client):
    for _ in range(3):
        assert client.post("/auth/login", headers=NOISY, data={"secret": "wrong"}).status_code == 403
    assert token(client, NOISY).status_code == 429


def test_successful_and_secretless_requests_are_not_counted(client):
    for _ in range(10):
        assert token(client, NOISY).status_code == 400
        assert token(client, NOISY, "").status_code == 401


def test_one_clients_codes_do_not_evict_another(client, main_module):
    verifier, challenge = pkce_pair()
    kept = authorize(client, OTHER, challenge)
    first = authorize(client, NOISY)
    for _ in range(main_module.MAX_PENDING_AUTH_CODES_PER_CLIENT):
        authorize(client, NOISY)
    assert first not in main_module.AUTH_CODES
    assert len(main_module.AUTH_CODES) == main_module.MAX_PENDING_AUTH_CODES_PER_CLIENT + 1
    r = token(client, OTHER, grant_type="authorization_code", code=kept,
              redirect_uri=REDIRECT, code_verifier=verifier)
    assert r.status_code == 200


@pytest.mark.parametrize("name", [HEADER, ""])
def test_nothing_is_refused_without_the_header_or_the_setting(client, main_module, monkeypatch, name):
    monkeypatch.setattr(main_module, "CLIENT_IP_HEADER", name)
    headers = {} if name else NOISY
    for _ in range(6):
        assert token(client, headers, "wrong").status_code == 401
    assert token(client, headers).status_code == 400
    for _ in range(main_module.MAX_PENDING_AUTH_CODES_PER_CLIENT + 5):
        authorize(client, headers)
    assert len(main_module.AUTH_CODES) == main_module.MAX_PENDING_AUTH_CODES_PER_CLIENT + 5


def test_only_the_last_forwarded_address_counts(client):
    for i in range(3):
        token(client, {HEADER: f"198.51.100.{i}, 192.0.2.1"}, "wrong")
    assert token(client, NOISY).status_code == 429


@pytest.mark.parametrize("value,key", [
    (" 192.0.2.1 ", "192.0.2.1"),
    ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
    ("::ffff:192.0.2.1", "192.0.2.1"),
    ("not an address", None),
])
def test_client_network(value, key):
    assert client_network(value) == key


def test_limit_lifts_after_the_window_and_the_table_is_bounded():
    now = [0.0]
    limiter = FailureLimiter(limit=2, window=10, max_clients=2, clock=lambda: now[0])
    limiter.record("a")
    limiter.record("a")
    assert limiter.retry_after("a") == 10
    now[0] = 11
    assert limiter.retry_after("a") == 0
    for key in ("b", "c", "d"):
        limiter.record(key)
    assert len(limiter._failures) == 2


@pytest.mark.parametrize("grant_type", ["authorization_code", "refresh_token"])
def test_only_a_wrong_secret_waits(client, main_module, monkeypatch, grant_type):
    delay = 123.0  # a value nothing else sleeps for
    waited, real_sleep = [], main_module.asyncio.sleep

    async def sleep(seconds, *args):
        if seconds == delay:
            waited.append(seconds)
        else:
            await real_sleep(seconds, *args)

    monkeypatch.setattr(main_module, "WRONG_SECRET_DELAY_SECONDS", delay)
    monkeypatch.setattr(main_module.asyncio, "sleep", sleep)
    token(client, NOISY, grant_type=grant_type)
    assert waited == []
    token(client, NOISY, "wrong", grant_type=grant_type)
    assert waited == [delay]


def block(client):
    for _ in range(3):
        token(client, NOISY, "wrong")
    assert token(client, NOISY).status_code == 429


def test_current_refresh_token_is_served_while_the_client_is_blocked(client, main_module):
    current = main_module.CONNECTOR_STORE.issue("test-client")["refresh_token"]
    block(client)
    r = token(client, NOISY, refresh_token=current)
    assert r.status_code == 200
    # the replaced token is no longer current, the new one is
    assert token(client, NOISY, refresh_token=current).status_code == 429
    assert token(client, NOISY, refresh_token=r.json()["refresh_token"]).status_code == 200


def test_current_refresh_token_does_not_skip_the_secret_check(client, main_module):
    current = main_module.CONNECTOR_STORE.issue("test-client")["refresh_token"]
    block(client)
    assert token(client, NOISY, "wrong", refresh_token=current).status_code == 429
    assert token(client, NOISY).status_code == 429
    assert token(client, NOISY, refresh_token=current).status_code == 200


def test_wrong_secrets_with_a_current_token_are_capped(client, main_module):
    current = main_module.CONNECTOR_STORE.issue("test-client")["refresh_token"]
    block(client)
    for _ in range(3):
        assert token(client, NOISY, "wrong", refresh_token=current).status_code == 429
    assert token(client, NOISY, refresh_token=current).status_code == 429
    # other clients are unaffected
    assert token(client, OTHER, refresh_token=current).status_code == 200


def test_current_refresh_token_only_counts_for_the_refresh_grant(client, main_module):
    current = main_module.CONNECTOR_STORE.issue("test-client")["refresh_token"]
    block(client)
    r = token(client, NOISY, grant_type="authorization_code", refresh_token=current)
    assert r.status_code == 429
