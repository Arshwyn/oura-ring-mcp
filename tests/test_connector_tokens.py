import json

import pytest

from connector_tokens import ConnectorTokenStore, hash_token


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


class Backend:
    """Fake persistence: stores the saved state as JSON text."""

    def __init__(self):
        self.text = None

    def load(self):
        return None if self.text is None else json.loads(self.text)

    def save(self, state):
        self.text = json.dumps(state)


def make(clock=None, backend=None, warnings=None, **kw):
    warnings = warnings if warnings is not None else []
    return ConnectorTokenStore(
        load=backend.load if backend else None,
        save=backend.save if backend else None,
        now=clock or Clock(),
        warn=warnings.append,
        **kw,
    )


def test_issue_and_lookup():
    s = make()
    out = s.issue("c1")
    assert out["expires_in"] == 3600
    assert out["access_token"] != out["refresh_token"]
    assert s.lookup_access(out["access_token"]) == "c1"
    assert s.lookup_access("nope") is None
    for v in (None, "", 5, {}):
        assert s.lookup_access(v) is None


def test_access_token_expires():
    c = Clock()
    s = make(c)
    tok = s.issue("c1")["access_token"]
    c.t += 3599
    assert s.lookup_access(tok) == "c1"
    c.t += 1
    assert s.lookup_access(tok) is None


def test_refresh_rotates():
    s = make()
    first = s.issue("c1")
    second = s.refresh(first["refresh_token"], "c1")
    assert second["refresh_token"] != first["refresh_token"]
    assert s.lookup_access(second["access_token"]) == "c1"
    assert s.refresh(first["refresh_token"], "c1") == {"error": "invalid_grant"}


def test_reuse_revokes_family():
    s = make()
    first = s.issue("c1")
    second = s.refresh(first["refresh_token"], "c1")
    assert s.refresh(first["refresh_token"], "c1")["error"] == "invalid_grant"
    assert s.lookup_access(second["access_token"]) is None
    assert s.refresh(second["refresh_token"], "c1")["error"] == "invalid_grant"


def test_reuse_does_not_touch_other_families():
    s = make()
    a = s.issue("c1")
    b = s.issue("c1")
    a2 = s.refresh(a["refresh_token"], "c1")
    s.refresh(a["refresh_token"], "c1")
    assert s.lookup_access(a2["access_token"]) is None
    assert s.lookup_access(b["access_token"]) == "c1"


def test_other_client_rejected_without_burning_token():
    s = make()
    a = s.issue("c1")
    assert s.refresh(a["refresh_token"], "c2")["error"] == "invalid_grant"
    assert s.refresh(a["refresh_token"], "c1")["refresh_token"]


def test_bad_refresh_inputs():
    s = make()
    for v in ("nope", "", None, 5):
        assert s.refresh(v, "c1")["error"] == "invalid_grant"


def test_refresh_expiry_slides():
    c = Clock(0)
    s = make(c, access_ttl=10, refresh_ttl=1000)
    cur = s.issue("c1")
    for _ in range(3):
        c.t += 900
        cur = s.refresh(cur["refresh_token"], "c1")
        assert "refresh_token" in cur
    c.t += 1000
    assert s.refresh(cur["refresh_token"], "c1")["error"] == "invalid_grant"


def test_revoke_all_persists_empty_state():
    b = Backend()
    s = make(backend=b)
    out = s.issue("c1")
    s.revoke_all()
    assert s.lookup_access(out["access_token"]) is None
    assert make(backend=b).lookup_access(out["access_token"]) is None
    assert json.loads(b.text)["access"] == {}


def test_persists_hashes_only_and_survives_restart():
    b = Backend()
    out = make(backend=b).issue("c1")
    assert out["access_token"] not in b.text
    assert out["refresh_token"] not in b.text
    assert hash_token(out["access_token"]) in b.text
    s2 = make(backend=b)
    assert s2.lookup_access(out["access_token"]) == "c1"
    assert s2.refresh(out["refresh_token"], "c1")["access_token"]


def test_expired_entries_pruned():
    b = Backend()
    c = Clock(0)
    make(c, b, access_ttl=10, refresh_ttl=20).issue("c1")
    c.t = 100
    s = make(c, b)
    s.issue("c2")
    state = json.loads(b.text)
    assert len(state["access"]) == 1 and len(state["refresh"]) == 1


def test_load_failure_warns_and_works():
    def boom():
        raise RuntimeError("secret-detail")

    warnings = []
    saved = []
    s = ConnectorTokenStore(load=boom, save=saved.append, warn=warnings.append)
    out = s.issue("c1")
    assert s.lookup_access(out["access_token"]) == "c1"
    assert len(warnings) == 1 and "secret-detail" not in warnings[0]
    assert saved == []


def test_garbage_state_disables_persistence_without_overwrite():
    saved = []
    warnings = []
    s = ConnectorTokenStore(load=lambda: {"access": "x"}, save=saved.append, warn=warnings.append)
    out = s.issue("c1")
    assert s.lookup_access(out["access_token"]) == "c1"
    assert saved == [] and len(warnings) == 1


def test_save_failure_warns_and_works():
    def boom(state):
        raise RuntimeError("secret-detail")

    warnings = []
    s = ConnectorTokenStore(load=lambda: None, save=boom, warn=warnings.append)
    out = s.issue("c1")
    assert s.lookup_access(out["access_token"]) == "c1"
    assert len(warnings) == 1 and "secret-detail" not in warnings[0]


class FlakyBackend(Backend):
    def __init__(self):
        super().__init__()
        self.fail = False
        self.loads = 0
        self.saves = 0

    def load(self):
        self.loads += 1
        if self.fail:
            raise RuntimeError("secret-detail")
        return super().load()

    def save(self, state):
        self.saves += 1
        super().save(state)


def outage():
    """A stored session, then a new store whose first read fails."""
    b = FlakyBackend()
    c = Clock()
    stored = make(c, b).issue("c1")
    b.fail = True
    b.saves = 0
    warnings = []
    s = make(c, b, warnings)
    return b, c, s, stored, warnings


def test_late_load_restores_stored_and_keeps_new_tokens():
    b, c, s, stored, warnings = outage()
    assert s.lookup_access(stored["access_token"]) is None
    minted = s.issue("c1")
    b.fail = False
    c.t += 10
    assert s.load_pending()
    s.retry_load()
    assert not s.load_pending()
    for out in (stored, minted):
        assert s.lookup_access(out["access_token"]) == "c1"
        assert hash_token(out["access_token"]) in b.text
        assert hash_token(out["refresh_token"]) in b.text
    assert s.refresh(stored["refresh_token"], "c1")["access_token"]
    assert s.refresh(minted["refresh_token"], "c1")["access_token"]
    assert all("secret-detail" not in w for w in warnings)


@pytest.mark.parametrize("trigger", ["issue", "refresh"])
def test_issue_and_refresh_retry_the_load(trigger):
    b, c, s, stored, _ = outage()
    b.fail = False
    c.t += 10
    if trigger == "issue":
        s.issue("c1")
        assert s.lookup_access(stored["access_token"]) == "c1"
    else:
        assert s.refresh(stored["refresh_token"], "c1")["access_token"]


def test_no_save_and_rate_limited_loads_while_unread():
    b, c, s, stored, warnings = outage()
    b.loads = 0
    minted = s.issue("c1")
    s.refresh(minted["refresh_token"], "c1")
    assert s.refresh(stored["refresh_token"], "c1") == {"error": "temporarily_unavailable"}
    assert b.loads == 0 and not s.load_pending()
    c.t += 10
    for _ in range(3):
        s.retry_load()
        s.issue("c1")
    assert b.loads == 1
    c.t += 10
    s.issue("c1")
    assert b.loads == 2
    assert b.saves == 0
    assert len(warnings) == 1


def test_revoke_all_while_unread_is_not_undone():
    b, c, s, stored, _ = outage()
    s.revoke_all()
    b.fail = False
    c.t += 10
    s.retry_load()
    assert s.lookup_access(stored["access_token"]) is None
    assert json.loads(b.text)["access"] == {}


def test_unparseable_row_is_not_retried_or_overwritten():
    c = Clock()
    loads, saved = [], []

    def load():
        loads.append(1)
        return {"access": "x"}

    s = ConnectorTokenStore(load=load, save=saved.append, now=c, warn=lambda m: None)
    c.t += 100
    assert not s.load_pending()
    s.retry_load()
    s.issue("c1")
    assert s.refresh("nope", "c1") == {"error": "invalid_grant"}
    assert len(loads) == 1 and saved == []


def test_reuse_logs_one_warning_without_token_material():
    warnings = []
    s = make(warnings=warnings)
    client_id = "c\n" + "x" * 500
    first = s.issue(client_id)
    second = s.refresh(first["refresh_token"], client_id)
    s.refresh(first["refresh_token"], client_id)
    s.refresh(second["refresh_token"], client_id)
    assert len(warnings) == 1
    message = warnings[0]
    assert message.startswith("Refresh token reuse detected")
    assert repr("c\n" + "x" * 198 + "...") in message and "\n" not in message
    for token in (first["refresh_token"], second["refresh_token"]):
        assert token not in message and hash_token(token) not in message


def test_rejected_refreshes_that_are_not_reuse_log_nothing():
    warnings = []
    c = Clock()
    s = make(c, warnings=warnings)
    out = s.issue("c1")
    s.refresh("unknown", "c1")
    s.refresh(out["refresh_token"], "c2")
    c.t += 91 * 24 * 60 * 60
    s.refresh(out["refresh_token"], "c1")
    assert warnings == []


def test_is_current_refresh():
    now = [1_000.0]
    store = ConnectorTokenStore(now=lambda: now[0], refresh_ttl=100, warn=lambda m: None)
    first = store.issue("a")["refresh_token"]
    assert store.is_current_refresh(first, "a")
    for token, client_id in [(first, "b"), ("unknown", "a"), ("", "a"), (None, "a")]:
        assert not store.is_current_refresh(token, client_id)
    second = store.refresh(first, "a")["refresh_token"]
    assert not store.is_current_refresh(first, "a")
    assert store.is_current_refresh(second, "a")
    now[0] += 100
    assert not store.is_current_refresh(second, "a")
