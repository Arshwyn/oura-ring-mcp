import asyncio
import threading

from connector_tokens import ConnectorTokenStore


def make_store(saved, gate, calls):
    """A store whose first read fails and whose retry blocks until gate is set."""
    def load():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("down")
        assert gate.wait(5)
        return saved

    now = [1_000_000.0]
    store = ConnectorTokenStore(load=load, save=lambda s: None, now=lambda: now[0], warn=lambda m: None)
    now[0] += 10
    return store


def stored_token():
    saved = {}
    token = ConnectorTokenStore(save=saved.update, now=lambda: 1_000_000.0).issue("test-client")["access_token"]
    return saved, token


def test_known_token_is_verified_without_waiting_for_the_store(main_module, monkeypatch):
    gate, calls = threading.Event(), []
    saved, stored = stored_token()
    store = make_store(saved, gate, calls)
    fresh = store._mint("test-client", "family")["access_token"]
    monkeypatch.setattr(main_module, "CONNECTOR_STORE", store)

    async def run():
        verifier = main_module.BearerTokenVerifier()
        assert await asyncio.wait_for(verifier.verify_token(fresh), 1) is not None
        assert not gate.is_set()
        gate.set()
        await verifier._store_retry

    asyncio.run(run())
    assert len(calls) == 2 and store.lookup_access(stored)


def test_unknown_tokens_share_one_retry(main_module, monkeypatch):
    gate, calls, threads = threading.Event(), [], []
    saved, stored = stored_token()
    store = make_store(saved, gate, calls)
    monkeypatch.setattr(main_module, "CONNECTOR_STORE", store)
    real_to_thread = asyncio.to_thread

    async def counting_to_thread(fn, *args):
        threads.append(fn)
        return await real_to_thread(fn, *args)

    monkeypatch.setattr(main_module.asyncio, "to_thread", counting_to_thread)

    async def run():
        verifier = main_module.BearerTokenVerifier()
        waiting = [asyncio.ensure_future(verifier.verify_token(t)) for t in [stored, "bad"] * 5]
        await asyncio.sleep(0.05)
        waiting[0].cancel()
        gate.set()
        return await asyncio.gather(*waiting[1:])

    results = asyncio.run(run())
    assert [r is not None for r in results] == [False, True] * 4 + [False]
    assert len(threads) == 1 and len(calls) == 2


def test_token_loaded_by_someone_else_after_the_first_lookup_is_accepted(main_module, monkeypatch):
    gate, calls = threading.Event(), []
    gate.set()
    saved, stored = stored_token()
    store = make_store(saved, gate, calls)
    monkeypatch.setattr(main_module, "CONNECTOR_STORE", store)

    def finish_load_first():
        store.retry_load()
        return False

    monkeypatch.setattr(store, "load_pending", finish_load_first)

    assert asyncio.run(main_module.BearerTokenVerifier().verify_token(stored)) is not None


def test_waiting_requests_do_not_wait_for_the_recovery_write(main_module, monkeypatch):
    read, write, calls, written = threading.Event(), threading.Event(), [], []
    read.set()
    saved, stored = stored_token()
    store = make_store(saved, read, calls)

    def slow_save(state):
        assert write.wait(5)
        written.append(state)

    store._save_fn, store._persist = slow_save, True
    monkeypatch.setattr(main_module, "CONNECTOR_STORE", store)

    async def run():
        verifier = main_module.BearerTokenVerifier()
        results = await asyncio.wait_for(
            asyncio.gather(verifier.verify_token(stored), verifier.verify_token("bad")), 1
        )
        assert results[0] is not None and results[1] is None
        assert not written
        write.set()
        await verifier._store_retry

    asyncio.run(run())
    assert written[0]["access"] == saved["access"]
