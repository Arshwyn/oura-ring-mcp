import os
import asyncio
import json
import logging
import re
import httpx
import time
import secrets
import hashlib
import base64
import hmac
from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import RedirectResponse, JSONResponse, HTMLResponse, Response
from starlette.routing import Route
from urllib.parse import urlencode
from fastmcp import FastMCP
from fastmcp.server.auth import TokenVerifier, AccessToken
from fastmcp.server.auth.middleware import RequireAuthMiddleware
from mcp.server.auth.routes import build_resource_metadata_url
from starlette.middleware.cors import CORSMiddleware
from supabase import create_client, Client, ClientOptions
from datetime import datetime, timezone
from connector_tokens import ConnectorTokenStore, hash_token
from auth_link import (
    COOKIE_NAME, STATE_TTL_SECONDS, WRONG_SECRET_DELAY_SECONDS, AttemptGate, FailureLimiter, LinkStateStore,
    client_network, secret_matches,
)
from redirect_uris import parse_mcp_redirect_uris
from oauth_token import NO_STORE_HEADERS, client_authenticated, handle_refresh_grant, token_response

# --- CONFIGURATION ---

# Oura's own OAuth -- authenticates *this server* to the real Oura API.
# Unrelated to the Claude-connector OAuth below; don't conflate the two.
CLIENT_ID = os.getenv("CLIENT_ID")
CLIENT_SECRET = os.getenv("CLIENT_SECRET")
REDIRECT_URI = os.getenv("REDIRECT_URI")
SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

OURA_AUTH_URL = "https://cloud.ouraring.com/oauth/authorize"
# The scopes in Oura's published API specification.
OURA_PUBLISHED_SCOPES = ("email", "personal", "daily", "heartrate", "workout", "tag", "session", "spo2", "heart_health")
# Not published, but the API asks for them by name (ring configuration, resilience).
# The login form can leave them out in case Oura refuses them.
OURA_UNPUBLISHED_SCOPES = ("ring_configuration", "stress")
OURA_TOKEN_URL = "https://api.ouraring.com/oauth/token"
OURA_BASE_URL = "https://api.ouraring.com/v2/usercollection"

REQUIRED_SETTINGS = (
    "BASE_URL", "CLIENT_ID", "CLIENT_SECRET", "REDIRECT_URI",
    "MCP_CLIENT_ID", "MCP_CLIENT_SECRET", "SUPABASE_URL", "SUPABASE_KEY",
)
# Fail at startup, not on first use. Names only: values are never printed.
_missing = [name for name in REQUIRED_SETTINGS if not os.getenv(name, "").strip()]
if _missing:
    raise RuntimeError(f"Missing required environment variables: {', '.join(_missing)}")

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
# Requests can be waiting on the connector state read, so it gets its own client
# that gives up quickly (the store retries later). Writes keep the defaults.
STORE_READ_TIMEOUT_SECONDS = 5
STORE_READ_POLL_SECONDS = 0.05
store_reader: Client = create_client(
    SUPABASE_URL, SUPABASE_KEY,
    options=ClientOptions(
        postgrest_client_timeout=STORE_READ_TIMEOUT_SECONDS, postgrest_client_retry=False,
    ),
)

MCP_NAME = "oura"

# The public URL this server is reachable at, exactly as configured in
# Claude's "Remote MCP server URL" field (bare origin, no path -- the
# convention that works with the connector). Everything below (issuer,
# endpoints, the protected-resource "resource" field) is derived from this
# static value rather than request headers, so there's no reverse-proxy
# "trust proxy" step some frameworks require --
# it's never wrong regardless of what X-Forwarded-Proto says.
BASE_URL = os.getenv("BASE_URL")

# The Claude-connector-facing OAuth client. Distinct env vars from Oura's
# CLIENT_ID/CLIENT_SECRET above -- this is a single, pre-shared client_id
# (typed into Claude's "OAuth Client ID" field) and client_secret (typed
# into "OAuth Client Secret"), not a per-user credential. Dynamic client
# registration is disabled below, so these fields double as the actual
# access credential -- see /oauth/register.
MCP_CLIENT_ID = os.getenv("MCP_CLIENT_ID")
MCP_CLIENT_SECRET = os.getenv("MCP_CLIENT_SECRET")
# Allowed connector callbacks: MCP_REDIRECT_URI plus the comma-separated
# MCP_REDIRECT_URIS. Claude's callback is a fixed, documented URL, so it is the
# default only when neither variable is set. Invalid entries stop startup.
MCP_REDIRECT_URIS_ALLOWED = parse_mcp_redirect_uris(
    os.getenv("MCP_REDIRECT_URI"), os.getenv("MCP_REDIRECT_URIS")
)

# Optional: the request header in which a trusted reverse proxy puts the client
# address. Per-client limits apply only to requests that carry it.
CLIENT_IP_HEADER = os.getenv("CLIENT_IP_HEADER", "").strip()

AUTH_CODE_TTL_SECONDS = 5 * 60
# Bounds what unfinished sign-ins can hold in memory. Real use has a handful
# pending; the oldest is dropped first so a flood cannot block new sign-ins.
MAX_PENDING_AUTH_CODES = 1000
MAX_PENDING_AUTH_CODES_PER_CLIENT = 20
# RFC 7636 verifiers and challenges are at most 128 characters.
MAX_CODE_CHALLENGE_LENGTH = 128

# Authorization codes are short-lived and stay in memory. Connector access and
# refresh tokens (hashes only) are persisted -- see CONNECTOR_STORE below.
AUTH_CODES = {}

# Row in auth_store (same table as the Oura tokens) holding the hashed
# connector token state.
CONNECTOR_TOKENS_ROW = "oura_connector_tokens"


def save_tokens(tokens):
    try:
        data = {
            "mcp_name": MCP_NAME,
            "tokens": tokens,
            "updated_at": datetime.now(timezone.utc).isoformat()
        }
        supabase.table("auth_store").upsert(data).execute()
        print(f"Tokens saved to Supabase for {MCP_NAME}.")
    except Exception as e:
        print(f"Error saving tokens to Supabase: {type(e).__name__}")

def load_tokens():
    try:
        response = supabase.table("auth_store").select("tokens").eq("mcp_name", MCP_NAME).execute()
        if response.data and len(response.data) > 0:
            return response.data[0].get("tokens")
        return None
    except Exception as e:
        print(f"Error loading tokens from Supabase: {type(e).__name__}")
        return None

def load_connector_state():
    """Return the stored connector token state, or None when no row exists yet."""
    response = store_reader.table("auth_store").select("tokens").eq("mcp_name", CONNECTOR_TOKENS_ROW).execute()
    if response.data and len(response.data) > 0:
        return response.data[0].get("tokens")
    return None

def save_connector_state(state):
    supabase.table("auth_store").upsert({
        "mcp_name": CONNECTOR_TOKENS_ROW,
        "tokens": state,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }).execute()

# Failures to load or save never raise: the store logs a warning (no token
# values), keeps working in memory and retries a failed load later.
CONNECTOR_STORE = ConnectorTokenStore(load=load_connector_state, save=save_connector_state)

LOG_FIELD_CAP = 200

def cap_text(value, limit=LOG_FIELD_CAP):
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "..."

class TokenRefreshError(Exception):
    """Refresh failure carrying only a sanitized summary (never the raw body)."""

    def __init__(self, status_code, summary):
        self.status_code = status_code
        self.summary = summary
        super().__init__(f"Refresh failed ({status_code}): {summary}")

# RFC 6749 error codes. Anything else is provider free text and is not logged.
OAUTH_ERROR_CODES = frozenset({
    "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
    "unsupported_grant_type", "unsupported_response_type", "invalid_scope",
    "access_denied", "server_error", "temporarily_unavailable",
})

def summarize_token_error(resp):
    """Build a log-safe summary of an Oura token error response."""
    try:
        body = resp.json()
    except Exception:
        body = None
    if not isinstance(body, dict):
        return f"body not parseable ({len(resp.text)} chars)"
    error = body.get("error")
    if not isinstance(error, str):
        return "no error fields in body"
    return f"error={(error if error in OAUTH_ERROR_CODES else '<unrecognized>')!r}"

async def refresh_access_token(refresh_token):
    async with httpx.AsyncClient() as client:
        payload = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET
        }
        resp = await client.post(OURA_TOKEN_URL, data=payload)
        if resp.status_code != 200:
            raise TokenRefreshError(resp.status_code, summarize_token_error(resp))

        new_tokens = resp.json()

        if "refresh_token" not in new_tokens:
            new_tokens["refresh_token"] = refresh_token

        save_tokens(new_tokens)
        return new_tokens.get("access_token")

# Oura refresh tokens are single use, so only one refresh may run at a time.
REFRESH_LOCK = asyncio.Lock()

async def renew_access_token(used_token):
    """Return a token to replace used_token, refreshing only if nobody else has."""
    async with REFRESH_LOCK:
        tokens = load_tokens() or {}
        current = tokens.get("access_token")
        if current and current != used_token:
            return current
        return await refresh_access_token(tokens["refresh_token"])

async def get_valid_token():
    tokens = load_tokens()
    if not tokens or not tokens.get("access_token"):
        return None
    return tokens.get("access_token")

RECONNECT_MESSAGE = "Your Oura connection has expired. Please visit /auth/login to reconnect."

# Oura answers a token that lacks a scope with a 401 naming the scope.
MISSING_SCOPE = re.compile(r"not authorized (?:to )?access (?:extapi:)?([A-Za-z0-9_]+) scope", re.IGNORECASE)
# How long an endpoint that refused a freshly refreshed token causes no further
# refresh. Short, because an expiry inside it goes unnoticed by that endpoint.
REFUSED_ENDPOINT_SECONDS = 5 * 60
# endpoint -> monotonic time until which its 401 does not trigger a refresh
REFUSED_AFTER_REFRESH = {}

# For a refusal that gives no reason, so either cause is possible.
REFUSED_MESSAGE = ("Oura did not allow this request: the link may lack a permission this data needs, "
                   "or it may have expired. Visit /auth/login to link again.")

def permission_message(scope=None):
    known = scope if scope in OURA_PUBLISHED_SCOPES + OURA_UNPUBLISHED_SCOPES else None
    named = f" the '{known}' permission" if known else " a permission this data needs"
    return (f"Oura did not allow this request: the link may not include{named}. "
            "Visit /auth/login to link again and allow it.")

def missing_scope_message(resp):
    """The message for a 401 that is about a permission, else None."""
    match = MISSING_SCOPE.search(resp.text)
    if not match:
        return None
    message = permission_message(match.group(1).lower())
    print(f"Oura request refused: {message}")
    return message

REQUEST_FAILED_MESSAGE = "Request to Oura failed"

async def make_oura_request(endpoint: str, params: dict = None):
    token = await get_valid_token()
    if not token:
        return {"error": "Authentication required. Please visit /auth/login"}

    headers = {"Authorization": f"Bearer {token}"}
    url = f"{OURA_BASE_URL}/{endpoint}"

    if params:
        params = {k: v for k, v in params.items() if v is not None}

    async with httpx.AsyncClient() as client:
        try:
            resp = await client.get(url, headers=headers, params=params)

            if resp.status_code == 401:
                # A missing permission is not an expired token: refreshing cannot help.
                refused = missing_scope_message(resp)
                if refused:
                    return {"error": refused}
                if time.monotonic() < REFUSED_AFTER_REFRESH.get(endpoint, 0):
                    return {"error": REFUSED_MESSAGE}
                print("Token expired, refreshing...")
                tokens = load_tokens()
                if tokens and "refresh_token" in tokens:
                    stage = "refresh"
                    try:
                        new_token = await renew_access_token(token)
                        headers["Authorization"] = f"Bearer {new_token}"
                        stage = "retry"
                        resp = await client.get(url, headers=headers, params=params)
                        if resp.status_code == 401:
                            # The token is new, so this is not about expiry.
                            print("Token retry failed: status 401")
                            refused = missing_scope_message(resp)
                            if not refused:
                                REFUSED_AFTER_REFRESH[endpoint] = time.monotonic() + REFUSED_ENDPOINT_SECONDS
                            return {"error": refused or REFUSED_MESSAGE}
                    except Exception as e:
                        if isinstance(e, TokenRefreshError):
                            print(f"Token {stage} failed: {type(e).__name__}, status {e.status_code}, {e.summary}")
                        else:
                            print(f"Token {stage} failed: {type(e).__name__}")
                        # Only Oura rejecting the refresh token means the link is gone.
                        if stage == "refresh" and isinstance(e, TokenRefreshError) and e.status_code in (400, 401):
                            return {"error": RECONNECT_MESSAGE}
                        return {"error": REQUEST_FAILED_MESSAGE}
                else:
                    return {"error": "No refresh token available. Please visit /auth/login to authenticate again."}

            if resp.status_code == 403:
                return {"error": "API Error 403: a permission is not granted or the Oura membership has lapsed"}

            if resp.status_code != 200:
                return {"error": f"API Error {resp.status_code}"}

            return resp.json()
        except Exception as e:
            print(f"Oura request failed: {type(e).__name__}")
            return {"error": REQUEST_FAILED_MESSAGE}


# --- CLAUDE CONNECTOR AUTH (bearer-token verification for the MCP transport) ---

async def resource_metadata(request: Request):
    # Must exactly match the connector's configured "Remote MCP server URL",
    # including path -- an Anthropic-specific requirement, not just an
    # MCP-spec nicety. If the connector ends up configured with anything
    # other than the bare BASE_URL (e.g. a trailing slash), this needs to
    # be updated to match the real, user-confirmed value.
    return JSONResponse({
        "resource": BASE_URL,
        "authorization_servers": [BASE_URL],
    })


class BearerTokenVerifier(TokenVerifier):
    """Verifies access tokens issued by /oauth/token against CONNECTOR_STORE.

    Wired into FastMCP's `auth=` below, this makes FastMCP wrap the MCP
    transport endpoint (every tool call and the transport itself) in a real
    bearer-token check -- a 401 with the correct WWW-Authenticate header on
    failure, handled by the framework rather than hand-rolled per route.
    """

    _store_retry = None

    def _retry_store_load(self):
        """Start a retry of the failed store read, or return the one in flight."""
        if self._store_retry is None or self._store_retry.done():
            self._store_retry = asyncio.ensure_future(asyncio.to_thread(CONNECTOR_STORE.retry_load))
        return self._store_retry

    async def verify_token(self, token: str):
        # Memory first: a known token never waits for the database. An unknown
        # one may be in the unread stored state, so it waits for the shared retry.
        known = CONNECTOR_STORE.lookup_access(token) is not None
        if CONNECTOR_STORE.load_pending():
            retry = self._retry_store_load()
            if not known:
                # Wait for the read only: the write that follows it can be slow.
                # asyncio.wait never cancels the retry that other callers share.
                while CONNECTOR_STORE.load_pending() and not retry.done():
                    await asyncio.wait([retry], timeout=STORE_READ_POLL_SECONDS)
        if not known:
            # Look again: the stored state may have arrived since the first look.
            known = CONNECTOR_STORE.lookup_access(token) is not None
        if not known:
            return None
        return AccessToken(token=token, client_id=MCP_CLIENT_ID, scopes=[])

    def get_routes(self, mcp_path=None):
        # Served here (not via custom_route) so the 401 challenge advertises
        # the metadata URL: FastMCP only does so for routes the auth provider
        # itself contributes.
        routes = [Route("/.well-known/oauth-protected-resource", resource_metadata, methods=["GET"])]
        if mcp_path:
            # The stateless transport does not route GET or HEAD, which would
            # answer 405 without authenticating. Uptime checks and OAuth
            # discovery expect the 401 challenge there.
            challenge = RequireAuthMiddleware(
                Response(status_code=405, headers={"Allow": "POST"}),
                self.required_scopes,
                build_resource_metadata_url(self._get_resource_url(mcp_path)),
            )
            routes.append(Route(mcp_path, challenge, methods=["GET"]))
        return routes


mcp = FastMCP("oura-cloud", auth=BearerTokenVerifier(base_url=BASE_URL))

# --- MCP TOOLS ---

@mcp.tool()
async def get_personal_info() -> str:
    """Get user profile (Age, Weight, Height, Email)."""
    return json.dumps(await make_oura_request("personal_info"), indent=2)

@mcp.tool()
async def get_daily_sleep(start_date: str, end_date: str) -> str:
    """Get daily sleep summaries. Dates in YYYY-MM-DD."""
    return json.dumps(await make_oura_request("daily_sleep", {"start_date": start_date, "end_date": end_date}), indent=2)

@mcp.tool()
async def get_sleep_periods(start_date: str, end_date: str) -> str:
    """Get detailed sleep periods (hypnograms, phases)."""
    return json.dumps(await make_oura_request("sleep", {"start_date": start_date, "end_date": end_date}), indent=2)

@mcp.tool()
async def get_daily_activity(start_date: str, end_date: str) -> str:
    """Get daily activity summaries."""
    return json.dumps(await make_oura_request("daily_activity", {"start_date": start_date, "end_date": end_date}), indent=2)

@mcp.tool()
async def get_daily_readiness(start_date: str, end_date: str) -> str:
    """Get readiness scores."""
    return json.dumps(await make_oura_request("daily_readiness", {"start_date": start_date, "end_date": end_date}), indent=2)

@mcp.tool()
async def get_daily_spo2(start_date: str, end_date: str) -> str:
    """Get daily SpO2 averages."""
    return json.dumps(await make_oura_request("daily_spo2", {"start_date": start_date, "end_date": end_date}), indent=2)

@mcp.tool()
async def get_daily_stress(start_date: str, end_date: str) -> str:
    """Get daily stress summaries."""
    return json.dumps(await make_oura_request("daily_stress", {"start_date": start_date, "end_date": end_date}), indent=2)

@mcp.tool()
async def get_daily_resilience(start_date: str, end_date: str) -> str:
    """Get resilience score and contributors."""
    return json.dumps(await make_oura_request("daily_resilience", {"start_date": start_date, "end_date": end_date}), indent=2)

@mcp.tool()
async def get_daily_cardiovascular_age(start_date: str, end_date: str) -> str:
    """Get cardiovascular age data."""
    return json.dumps(await make_oura_request("daily_cardiovascular_age", {"start_date": start_date, "end_date": end_date}), indent=2)

@mcp.tool()
async def get_vo2_max(start_date: str, end_date: str) -> str:
    """Get VO2 Max estimates."""
    return json.dumps(await make_oura_request("vO2_max", {"start_date": start_date, "end_date": end_date}), indent=2)

@mcp.tool()
async def get_ring_configuration() -> str:
    """Get ring details (color, model, size)."""
    return json.dumps(await make_oura_request("ring_configuration"), indent=2)

@mcp.tool()
async def get_enhanced_tags(start_date: str, end_date: str) -> str:
    """Get tags (lifestyle, mood, symptoms)."""
    return json.dumps(await make_oura_request("enhanced_tag", {"start_date": start_date, "end_date": end_date}), indent=2)

# --- SERVER & OURA AUTH ROUTES ---

LINK_STATES = LinkStateStore()
WRONG_SECRET_GATE = AttemptGate()
# Shared by the login form and the token endpoint: both check the same secret.
FAILED_ATTEMPTS = FailureLimiter()

def client_key(request: Request):
    """What to limit this request under, or None to apply no per-client limit."""
    values = request.headers.getlist(CLIENT_IP_HEADER) if CLIENT_IP_HEADER else []
    if not values:
        return None
    # The last entry is the one added by the nearest proxy.
    return client_network(values[-1].split(",")[-1])

LOGIN_FORM = """<!doctype html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Link Oura</title><style>:root { color-scheme: light dark; }</style></head>
<body><form method="post" action="/auth/login">
<label>Connector secret <input type="password" name="secret" autocomplete="current-password" autofocus></label>
<button type="submit">Continue</button>
<p><label><input type="checkbox" name="published_only"> Only ask for Oura's published permissions (use this if Oura refuses the request)</label></p>
</form></body></html>"""

NO_STORE = {
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

# Far above what the login and token forms need, far below anything worth buffering.
MAX_LOGIN_BODY_BYTES = 8 * 1024
MAX_TOKEN_BODY_BYTES = 8 * 1024

async def read_capped_form(request: Request, limit: int):
    """Parse a form body, or return None once it exceeds the limit."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return None
    body = bytearray()
    async for chunk in request.stream():  # also bounds bodies sent without a length
        body += chunk
        if len(body) > limit:
            return None

    async def replay():
        return {"type": "http.request", "body": bytes(body), "more_body": False}

    return await Request(request.scope, replay).form()

@mcp.custom_route("/auth/login", methods=["GET", "POST"])
async def login(request: Request):
    if request.method in ("GET", "HEAD"):  # HEAD is added to every GET route
        return HTMLResponse(LOGIN_FORM, headers=NO_STORE)
    try:
        form = await read_capped_form(request, MAX_LOGIN_BODY_BYTES)
    except Exception:
        return HTMLResponse("Invalid request.", status_code=400, headers=NO_STORE)
    if form is None:
        return HTMLResponse("Request too large.", status_code=413, headers=NO_STORE)
    # No await from these checks to record() and hold(), so neither bound can be overrun.
    key = client_key(request)
    wait = FAILED_ATTEMPTS.retry_after(key) if key else 0
    if not wait and WRONG_SECRET_GATE.full():
        wait = 1
    if wait:
        return HTMLResponse(
            "Too many attempts. Try again shortly.", status_code=429,
            headers={**NO_STORE, "Retry-After": str(wait)},
        )
    supplied = form.get("secret")
    if not isinstance(supplied, str) or not secret_matches(supplied, MCP_CLIENT_SECRET):
        if key and supplied:
            FAILED_ATTEMPTS.record(key)
        with WRONG_SECRET_GATE.hold():
            await asyncio.sleep(WRONG_SECRET_DELAY_SECONDS)
        return HTMLResponse("Invalid secret.", status_code=403, headers=NO_STORE)
    scopes = OURA_PUBLISHED_SCOPES
    if not form.get("published_only"):
        scopes += OURA_UNPUBLISHED_SCOPES
    state = LINK_STATES.issue()
    params = urlencode({
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": " ".join(scopes),
        "state": state,
    })
    response = RedirectResponse(f"{OURA_AUTH_URL}?{params}", status_code=303, headers=NO_STORE)
    response.set_cookie(
        COOKIE_NAME, state, max_age=STATE_TTL_SECONDS, path="/auth",
        httponly=True, secure=True, samesite="lax",
    )
    return response

@mcp.custom_route("/auth/callback", methods=["GET"])
async def callback(request: Request) -> JSONResponse:
    # The link state is single-use, so the cookie is expired whatever the outcome.
    response = await _complete_link(request)
    response.delete_cookie(COOKIE_NAME, path="/auth")
    return response

async def _complete_link(request: Request) -> JSONResponse:
    valid = LINK_STATES.consume(
        request.query_params.get("state"), request.cookies.get(COOKIE_NAME)
    )
    if not valid:
        return JSONResponse(
            {"error": "Invalid or expired link state. Start again at /auth/login."},
            status_code=400, headers=NO_STORE,
        )
    code = request.query_params.get("code")
    refusal = request.query_params.get("error")
    if refusal and not code:
        known = refusal if refusal in OAUTH_ERROR_CODES else "<unrecognized>"
        print(f"/auth/callback refused by Oura: error={known!r}")
        return JSONResponse(
            {"error": "Oura refused the authorization; the existing link is unchanged. Start again at "
                      "/auth/login, ticking the published-permissions box if it was refused for a permission."},
            status_code=400, headers=NO_STORE,
        )
    if not code:
        return JSONResponse({"error": "No code received"}, status_code=400, headers=NO_STORE)

    async with httpx.AsyncClient() as client:
        try:
            payload = {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET
            }
            resp = await client.post(OURA_TOKEN_URL, data=payload)
            if resp.status_code != 200:
                print(f"/auth/callback token exchange failed: status {resp.status_code}, {summarize_token_error(resp)}")
                return JSONResponse(
                    {"error": f"Token exchange failed ({resp.status_code})"},
                    status_code=resp.status_code, headers=NO_STORE
                )
            tokens = resp.json()
            # A refresh in flight must not save over the new link.
            async with REFRESH_LOCK:
                save_tokens(tokens)
            return JSONResponse({"message": "Login Successful!"}, headers=NO_STORE)
        except Exception as e:
            # Type only: exception text can echo provider or request data.
            print(f"/auth/callback failed: {type(e).__name__}")
            return JSONResponse({"error": "Auth failed. Start again at /auth/login."}, status_code=500, headers=NO_STORE)

# --- CLAUDE CONNECTOR OAUTH ROUTES ---
# Real OAuth 2.1 + PKCE for the Claude-connector-facing flow. Dynamic client
# registration is disabled (single pre-shared client below); every rejection
# reason is logged, since that was the single biggest lever for diagnosing
# connector failures.

@mcp.custom_route("/.well-known/oauth-authorization-server", methods=["GET"])
async def oauth_metadata(request: Request):
    return JSONResponse({
        "issuer": BASE_URL,
        "authorization_endpoint": f"{BASE_URL}/oauth/authorize",
        "token_endpoint": f"{BASE_URL}/oauth/token",
        "scopes_supported": ["oura_mcp"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
    })

@mcp.custom_route("/oauth/register", methods=["POST"])
async def register_client(request: Request):
    print("POST /oauth/register rejected: dynamic client registration is disabled")
    return JSONResponse(
        {
            "error": "invalid_request",
            "error_description": "Dynamic client registration is disabled. Configure a Client ID and Client Secret manually in the connector's Advanced settings.",
        },
        status_code=400,
    )

def purge_auth_codes(key=None):
    """Drop expired codes, then the oldest until there is room for one more,
    first within the requesting client's own codes.
    """
    now = time.time()
    for code in [c for c, entry in AUTH_CODES.items() if entry["expires_at"] < now]:
        del AUTH_CODES[code]
    if key:
        own = [c for c, entry in AUTH_CODES.items() if entry["client"] == key]
        for code in own[:max(0, len(own) - MAX_PENDING_AUTH_CODES_PER_CLIENT + 1)]:
            del AUTH_CODES[code]
    while len(AUTH_CODES) >= MAX_PENDING_AUTH_CODES:
        del AUTH_CODES[next(iter(AUTH_CODES))]

@mcp.custom_route("/oauth/authorize", methods=["GET"])
async def oauth_authorize(request: Request):
    client_id = request.query_params.get("client_id")
    redirect_uri = request.query_params.get("redirect_uri")
    state = request.query_params.get("state")
    code_challenge = request.query_params.get("code_challenge")
    code_challenge_method = request.query_params.get("code_challenge_method")

    if client_id != MCP_CLIENT_ID:
        print(f"/oauth/authorize rejected: unknown client_id={cap_text(client_id)!r}")
        return JSONResponse({"error": "invalid_client"}, status_code=400)

    if not redirect_uri or redirect_uri not in MCP_REDIRECT_URIS_ALLOWED:
        # client_id isn't secret, so a mismatch here is expected during
        # initial setup (or from a scanner) -- log it, but never redirect
        # to a redirect_uri that isn't in the pre-configured set above.
        print(f"/oauth/authorize rejected: redirect_uri mismatch, received={cap_text((redirect_uri or '').split('?')[0])!r}")
        return JSONResponse(
            {"error": "invalid_request", "error_description": "redirect_uri does not match a configured value"},
            status_code=400,
        )

    if code_challenge and code_challenge_method != "S256":
        print(f"/oauth/authorize rejected: unsupported code_challenge_method={cap_text(code_challenge_method)!r}")
        return JSONResponse(
            {"error": "invalid_request", "error_description": "only the S256 code_challenge_method is supported"},
            status_code=400,
        )

    if code_challenge and len(code_challenge) > MAX_CODE_CHALLENGE_LENGTH:
        print("/oauth/authorize rejected: code_challenge too long")
        return JSONResponse(
            {"error": "invalid_request", "error_description": "code_challenge is too long"},
            status_code=400,
        )

    key = client_key(request)
    purge_auth_codes(key)
    code = secrets.token_hex(32)
    AUTH_CODES[code] = {
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "expires_at": time.time() + AUTH_CODE_TTL_SECONDS,
        "client": key,
    }

    redirect_params = {"code": code}
    if state is not None:
        redirect_params["state"] = state
    return RedirectResponse(f"{redirect_uri}?{urlencode(redirect_params)}")

def _basic_auth_credentials(request: Request):
    header = request.headers.get("authorization", "")
    if not header.startswith("Basic "):
        return None, None
    try:
        decoded = base64.b64decode(header[6:]).decode("utf-8")
        client_id, _, client_secret = decoded.partition(":")
        return client_id, client_secret
    except Exception:
        return None, None

def _verify_pkce(code_verifier: str, code_challenge: str) -> bool:
    digest = hashlib.sha256(code_verifier.encode()).digest()
    computed = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return hmac.compare_digest(computed, code_challenge)

@mcp.custom_route("/oauth/token", methods=["POST"])
async def oauth_token(request: Request):
    # Starlette's request.form() parses application/x-www-form-urlencoded
    # (what Claude sends for both the initial exchange and any retry)
    # without needing a separate parser registered, unlike some frameworks.
    try:
        form = await read_capped_form(request, MAX_TOKEN_BODY_BYTES)
    except Exception:
        return JSONResponse({"error": "invalid_request"}, status_code=400, headers=NO_STORE_HEADERS)
    if form is None:
        return JSONResponse({"error": "invalid_request"}, status_code=413, headers=NO_STORE_HEADERS)
    grant_type = form.get("grant_type")
    code = form.get("code")
    redirect_uri = form.get("redirect_uri")
    code_verifier = form.get("code_verifier")

    # Accept credentials via both client_secret_basic (Authorization header)
    # and client_secret_post (form body) -- supporting only one of these
    # was what cost a full failed round with the real connector.
    basic_client_id, basic_client_secret = _basic_auth_credentials(request)
    client_id = basic_client_id or form.get("client_id")
    client_secret = basic_client_secret if basic_client_id else form.get("client_secret")

    def respond(body, status_code=200):
        return JSONResponse(body, status_code=status_code, headers=NO_STORE_HEADERS)

    # A blocked client is refused, except for a refresh with a current token and
    # the right secret: several users of a hosted client can share an address.
    # Wrong secrets tried that way are counted against the token, so it cannot be
    # used to get round the limit. No await between a check and its record().
    key = client_key(request)
    wait = FAILED_ATTEMPTS.retry_after(key) if key else 0
    if wait and grant_type == "refresh_token" and CONNECTOR_STORE.is_current_refresh(
        form.get("refresh_token"), MCP_CLIENT_ID
    ):
        token_key = "refresh:" + hash_token(form.get("refresh_token"))
        if not FAILED_ATTEMPTS.retry_after(token_key):
            if client_authenticated(client_id, client_secret, MCP_CLIENT_ID, MCP_CLIENT_SECRET):
                wait = 0
            elif client_secret:
                FAILED_ATTEMPTS.record(token_key)
    if wait:
        print("/oauth/token rejected: too many failed attempts")
        return JSONResponse(
            {"error": "temporarily_unavailable"}, status_code=429,
            headers={**NO_STORE_HEADERS, "Retry-After": str(wait)},
        )
    if client_secret and not client_authenticated(client_id, client_secret, MCP_CLIENT_ID, MCP_CLIENT_SECRET):
        if key:
            FAILED_ATTEMPTS.record(key)
        await asyncio.sleep(WRONG_SECRET_DELAY_SECONDS)

    if grant_type == "refresh_token":
        # Store writes do network I/O; keep them off the event loop.
        status, body, reason = await asyncio.to_thread(
            handle_refresh_grant, CONNECTOR_STORE, MCP_CLIENT_ID, MCP_CLIENT_SECRET,
            client_id, client_secret, form.get("refresh_token"),
        )
        if status != 200:
            print(f"/oauth/token rejected: {reason} (refresh_token) for client_id={cap_text(client_id)!r}")
        return respond(body, status)

    if grant_type != "authorization_code":
        print(f"/oauth/token rejected: unsupported grant_type={cap_text(grant_type)!r}")
        return respond({"error": "unsupported_grant_type"}, 400)

    if not client_authenticated(client_id, client_secret, MCP_CLIENT_ID, MCP_CLIENT_SECRET):
        print(f"/oauth/token rejected: invalid_client for client_id={cap_text(client_id)!r}")
        return respond({"error": "invalid_client"}, 401)

    auth_code = AUTH_CODES.get(code)
    if not auth_code or auth_code["expires_at"] < time.time() or auth_code["redirect_uri"] != redirect_uri:
        print(f"/oauth/token rejected: invalid_grant for client_id={cap_text(client_id)!r} (missing/expired/reused code or redirect_uri mismatch)")
        return respond({"error": "invalid_grant"}, 400)
    del AUTH_CODES[code]

    if auth_code["code_challenge"]:
        if not code_verifier or not _verify_pkce(code_verifier, auth_code["code_challenge"]):
            print(f"/oauth/token rejected: PKCE verification failed for client_id={cap_text(client_id)!r}")
            return respond({"error": "invalid_grant"}, 400)

    # Store writes do network I/O; keep them off the event loop.
    issued = await asyncio.to_thread(CONNECTOR_STORE.issue, MCP_CLIENT_ID)
    return respond(token_response(issued))

# Kept off the bare origin ("/") on purpose -- that path is now the MCP
# Streamable HTTP endpoint itself (POST; GET and HEAD only challenge).
# Point any uptime monitor at /healthz for liveness.
@mcp.custom_route("/healthz", methods=["GET"])
async def health_check(request: Request):
    return JSONResponse({
        "status": "online",
        "mcp_server": "oura-cloud",
        "message": "Server is active"
    })


class AuthSecurityHeadersMiddleware:
    """Put the security headers on every /auth response, including the 404, 405
    and redirect responses the framework generates without reaching a route.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] != "http" or not (path == "/auth" or path.startswith("/auth/")):
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in NO_STORE.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


class McpAllowHeaderMiddleware:
    """Every 405 at the MCP endpoint names POST, the only method it serves. The
    framework otherwise builds Allow from whichever route matched the path first.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] != "/":
            await self.app(scope, receive, send)
            return

        async def send_with_allow(message):
            if message["type"] == "http.response.start" and message["status"] == 405:
                MutableHeaders(scope=message)["Allow"] = "POST"
            await send(message)

        await self.app(scope, receive, send_with_allow)


class RequestLoggingMiddleware:
    """Blanket method+path request trace, from the start rather than added
    as a later debugging escalation. Deliberately logs nothing else --
    several routes above carry secrets (client_secret, code_verifier,
    Authorization headers) that must never end up in logs. Plain ASGI
    (not BaseHTTPMiddleware) so it never touches the response body, which
    matters for the MCP transport's streaming responses.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            # The path is caller-controlled: cap it, and repr() escapes control characters.
            print(f"{datetime.now(timezone.utc).isoformat()} {cap_text(scope['method'])} {cap_text(scope['path'])!r}")
        await self.app(scope, receive, send)


class DropQueryString(logging.Filter):
    """Keep query strings, which can carry OAuth codes and state, out of the
    server's own log lines. Method, path and status are left in place.
    """

    def filter(self, record):
        if isinstance(record.args, tuple):
            record.args = tuple(
                a.split("?", 1)[0] if isinstance(a, str) and a.startswith("/") else a
                for a in record.args
            )
        return True


# Set on the loggers themselves, so it applies however uvicorn is started.
# "uvicorn.error" carries the WebSocket handshake lines.
for _name in ("uvicorn.access", "uvicorn.error"):
    logging.getLogger(_name).addFilter(DropQueryString())


# Streamable HTTP transport (MCP protocol 2025-03-26+): a single endpoint
# accepting POST with a JSON-RPC body -- what Claude's connector actually uses,
# not the legacy separate GET-a-stream-then-POST-messages pattern the old
# transport="sse" call provided. It is stateless: no Mcp-Session-Id is issued or
# required, so a restart or redeploy does not strand connected clients. Mounted at the bare origin ("/") per the
# convention that works with the Claude connector: it should
# be configured with just BASE_URL, no path. `auth=` above (BearerTokenVerifier)
# makes FastMCP wrap this route in a real bearer-token check on every
# request, returning 401 + a WWW-Authenticate header pointing at
# /.well-known/oauth-protected-resource on failure.
app = mcp.http_app(path="/", transport="http", stateless_http=True)

app.add_middleware(AuthSecurityHeadersMiddleware)

app.add_middleware(McpAllowHeaderMiddleware)

app.add_middleware(RequestLoggingMiddleware)

# Any origin may call, but never with browser credentials: clients authenticate
# with an explicit Authorization header, and the only cookie (/auth) is same-origin.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
