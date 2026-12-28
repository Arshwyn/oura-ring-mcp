"""Single-use, short-lived state for the Oura account link flow."""

import hmac
import ipaddress
import math
import secrets
import time
from contextlib import contextmanager

STATE_TTL_SECONDS = 10 * 60
MAX_PENDING = 100
COOKIE_NAME = "oura_link_state"
WRONG_SECRET_DELAY_SECONDS = 1.0
MAX_DELAYED_ATTEMPTS = 5
# Below MAX_DELAYED_ATTEMPTS, so one client cannot hold every slot.
MAX_FAILURES_PER_CLIENT = 3
FAILURE_WINDOW_SECONDS = 60
MAX_TRACKED_CLIENTS = 1000


def client_network(value):
    """The key a client address is limited under, or None if it is not an address.

    IPv6 is keyed by /64, which one client normally has to itself.
    """
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network((int(address) >> 64 << 64, 64)))
    return str(address)


class FailureLimiter:
    """Counts failed secret attempts per client over a sliding window.

    Only failures are recorded. The table is bounded, dropping the client that
    failed longest ago. Use from the event loop only.
    """

    def __init__(self, limit=MAX_FAILURES_PER_CLIENT, window=FAILURE_WINDOW_SECONDS,
                 max_clients=MAX_TRACKED_CLIENTS, clock=time.monotonic):
        self._limit = limit
        self._window = window
        self._max = max_clients
        self._clock = clock
        self._failures = {}

    def _recent(self, key):
        cutoff = self._clock() - self._window
        return [t for t in self._failures.get(key, ()) if t > cutoff]

    def retry_after(self, key):
        """Seconds the client has to wait, or 0 if it may try now."""
        recent = self._recent(key)
        if len(recent) < self._limit:
            return 0
        return max(1, math.ceil(recent[-self._limit] + self._window - self._clock()))

    def record(self, key):
        recent = self._recent(key)
        recent.append(self._clock())
        self._failures.pop(key, None)  # re-insert: the dict is kept oldest first
        while len(self._failures) >= self._max:
            del self._failures[next(iter(self._failures))]
        self._failures[key] = recent[-self._limit:]


class AttemptGate:
    """Bounds how many wrong-secret attempts can be waiting out their delay.

    While every slot is taken, further attempts are refused without looking at
    the secret, which caps the guess rate at ``limit`` per delay. Nothing stays
    locked once the delays end. Use from the event loop only.
    """

    def __init__(self, limit=MAX_DELAYED_ATTEMPTS):
        self._limit = limit
        self._held = 0

    def full(self):
        return self._held >= self._limit

    @contextmanager
    def hold(self):
        self._held += 1
        try:
            yield
        finally:
            self._held -= 1


class LinkStateStore:
    def __init__(self, ttl=STATE_TTL_SECONDS, max_pending=MAX_PENDING, clock=time.monotonic):
        self._ttl = ttl
        self._max = max_pending
        self._clock = clock
        self._pending = {}

    def _purge(self):
        now = self._clock()
        for key in [k for k, exp in self._pending.items() if exp <= now]:
            del self._pending[key]

    def issue(self):
        self._purge()
        while len(self._pending) >= self._max:
            del self._pending[next(iter(self._pending))]
        state = secrets.token_urlsafe(32)
        self._pending[state] = self._clock() + self._ttl
        return state

    def consume(self, query_state, cookie_state):
        """True only when both values match a stored, unexpired, unused state.

        A pending state that is presented is used up whatever the cookie says.
        """
        self._purge()
        if not query_state or self._pending.pop(query_state, None) is None:
            return False
        if not cookie_state:
            return False
        return hmac.compare_digest(query_state.encode(), cookie_state.encode())


def secret_matches(supplied, expected):
    if not supplied or not expected:
        return False
    return hmac.compare_digest(supplied.encode(), expected.encode())
