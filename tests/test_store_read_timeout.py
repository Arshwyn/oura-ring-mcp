import importlib.util
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
import supabase
from supabase._sync.client import create_client as real_create_client

MAIN = Path(__file__).resolve().parent.parent / "main.py"


def store_reader_options(monkeypatch, fake_db):
    """Import a private copy of main and return the options of its second client."""
    created = []

    def record(url, key, options=None):
        created.append(options)
        return fake_db

    monkeypatch.setattr(supabase, "create_client", record)
    spec = importlib.util.spec_from_file_location("main_copy", MAIN)
    spec.loader.exec_module(importlib.util.module_from_spec(spec))
    return created[1]


def test_store_read_gives_up_quickly_and_does_not_retry(main_module, fake_db, monkeypatch):
    options = store_reader_options(monkeypatch, fake_db)
    assert options.postgrest_client_timeout == main_module.STORE_READ_TIMEOUT_SECONDS == 5
    assert options.postgrest_client_retry is False
    options.postgrest_client_timeout = 1  # keep the test fast; whole seconds only
    requests, release = [], threading.Event()

    class Stall(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            release.wait(5)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Stall)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        reader = real_create_client(f"http://127.0.0.1:{server.server_port}", "test-key", options=options)
        started = time.monotonic()
        with pytest.raises(httpx.TimeoutException):
            reader.table("auth_store").select("tokens").execute()
        assert time.monotonic() - started < 3
        assert len(requests) == 1
    finally:
        release.set()
        server.shutdown()
        server.server_close()
