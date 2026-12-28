import asyncio
from urllib.parse import urlencode

import httpx
import pytest
from starlette.testclient import TestClient

from auth_link import AttemptGate

FORM = {"content-type": "application/x-www-form-urlencoded"}


@pytest.fixture()
def client(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "WRONG_SECRET_DELAY_SECONDS", 0)
    with TestClient(main_module.app, follow_redirects=False) as c:
        yield c


@pytest.mark.parametrize("chunked", [False, True])
def test_oversized_login_body_is_rejected(client, main_module, chunked):
    body = urlencode({"secret": "test-secret", "pad": "x" * main_module.MAX_LOGIN_BODY_BYTES}).encode()
    content = iter([body[:100], body[100:]]) if chunked else body
    r = client.post("/auth/login", content=content, headers=FORM)
    assert r.status_code == 413
    assert r.headers["cache-control"] == "no-store"
    assert "set-cookie" not in r.headers


@pytest.mark.parametrize("chunked", [False, True])
def test_normal_login_body_still_works(client, chunked):
    body = b"secret=test-secret"
    content = iter([body[:4], body[4:]]) if chunked else body
    r = client.post("/auth/login", content=content, headers=FORM)
    assert r.status_code == 303


def test_attempts_are_refused_while_the_gate_is_full(client, main_module, monkeypatch):
    gate = AttemptGate(limit=1)
    monkeypatch.setattr(main_module, "WRONG_SECRET_GATE", gate)
    with gate.hold():
        for secret in ("nope", "test-secret"):
            r = client.post("/auth/login", data={"secret": secret})
            assert r.status_code == 429
            assert r.headers["retry-after"] == "1"
            assert "set-cookie" not in r.headers
    assert client.post("/auth/login", data={"secret": "nope"}).status_code == 403
    assert client.post("/auth/login", data={"secret": "test-secret"}).status_code == 303


def test_parallel_wrong_attempts_are_bounded(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "WRONG_SECRET_DELAY_SECONDS", 0.2)
    monkeypatch.setattr(main_module, "WRONG_SECRET_GATE", AttemptGate(limit=2))

    async def run():
        transport = httpx.ASGITransport(app=main_module.app)
        async with httpx.AsyncClient(transport=transport, base_url="https://mcp.example.test") as c:
            responses = await asyncio.gather(*[c.post("/auth/login", data={"secret": "nope"}) for _ in range(6)])
        return sorted(r.status_code for r in responses)

    assert asyncio.run(run()) == [403, 403, 429, 429, 429, 429]
    assert not main_module.WRONG_SECRET_GATE.full()
