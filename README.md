# oura-ring-mcp

A remote MCP server that exposes your Oura Ring data (sleep, readiness,
activity, SpO2, stress, and more) as tools for Claude.

There are two separate OAuth layers:

1. **Oura OAuth** (`/auth/login`, `/auth/callback`): authorizes this server to
   call the Oura API on your behalf. Starting the link requires your
   `MCP_CLIENT_SECRET`, and the callback is protected by a single-use `state`.
   Tokens are stored in Supabase and refreshed automatically.
2. **Claude connector OAuth** (`/oauth/*`): protects this MCP server itself.
   Claude authenticates at the token endpoint with a pre-shared client ID and
   secret (`MCP_CLIENT_ID` / `MCP_CLIENT_SECRET`) and then uses the issued
   bearer tokens. Dynamic client registration is disabled.

## Prerequisites

- An Oura developer application (https://cloud.ouraring.com/oauth/applications).
- A Supabase project.
- A public HTTPS URL that reaches this server (used as `BASE_URL`).
- Python 3.11+ with [uv](https://docs.astral.sh/uv/), or Docker.

## Oura setup

1. Create an Oura application.
2. Register the redirect URI `<BASE_URL>/auth/callback`. It must exactly equal
   the `REDIRECT_URI` environment variable.
3. The scopes requested are those in Oura's published API specification
   (`email personal daily heartrate workout tag session spo2 heart_health`)
   plus `ring_configuration` and `stress`, which are not published but are
   needed for ring configuration and resilience (see `OURA_PUBLISHED_SCOPES`
   and `OURA_UNPUBLISHED_SCOPES` in `main.py`). Your application may need them
   enabled. If Oura refuses the request, start again at `/auth/login` and tick
   the box to ask for the published ones only. A refused authorization leaves
   the stored tokens as they are. A link made before a scope was added has to
   be redone to get it.

Only the OAuth flow is supported; Oura Personal Access Tokens are not.

## Supabase setup

Tokens are stored in a single table, `auth_store`. It holds one row for the
Oura tokens and one row (`oura_connector_tokens`) for the hashed connector
tokens described under [Connector tokens and persistence](#connector-tokens-and-persistence);
no extra SQL is needed for the second row. Run this in the Supabase SQL editor:

```sql
create table if not exists auth_store (
  mcp_name   text primary key,
  tokens     jsonb,
  updated_at timestamptz
);
```

Then enable row level security on the table:

```sql
alter table auth_store enable row level security;
```

The table holds Oura OAuth tokens, and tables created through SQL are
reachable through Supabase's API unless row level security is enabled. Do not
create any policies: with RLS enabled and no policies, only the service-role
(secret) key used by the server can access the table, and the `anon` and
`authenticated` roles are denied.

`SUPABASE_KEY` must be the project's secret key (`sb_secret_...`) or the legacy
`service_role` key. Keep it server-side and never use the anon/publishable key
or expose it to clients. If it is ever exposed, rotate it in the Supabase
dashboard and update `.env`.

How to verify: after running the SQL, the table shows RLS enabled in the
Supabase dashboard (Table Editor, or Authentication > Policies). The Supabase
Security Advisor may show an informational "RLS enabled, no policy" notice for
`auth_store`; this is expected, because the server uses the service-role key
and no policies are intended.

`mcp_name` must be the primary key (or unique) so the upsert resolves to one
row. Supabase is the only supported token store; the server will not start
without `SUPABASE_URL` and `SUPABASE_KEY`.

## Environment variables

Copy `.env.example` to `.env` and fill it in. The server stops at startup and
names every required variable that is missing or empty.

| Variable | Required | Description |
|----------|----------|-------------|
| `BASE_URL` | yes | Public HTTPS origin of this server, no path (also the connector's Remote MCP server URL). |
| `CLIENT_ID` | yes | Oura application client ID. |
| `CLIENT_SECRET` | yes | Oura application client secret. |
| `REDIRECT_URI` | yes | Oura OAuth redirect, `<BASE_URL>/auth/callback`. |
| `MCP_CLIENT_ID` | yes | Client ID you enter in Claude's connector form (any string). |
| `MCP_CLIENT_SECRET` | yes | Client secret you enter in Claude. Generate with `openssl rand -hex 32`. |
| `MCP_REDIRECT_URI` | no | A connector OAuth callback. The allowed set is the union of this and `MCP_REDIRECT_URIS`; the default `https://claude.ai/api/mcp/auth_callback` applies only when neither is set. |
| `MCP_REDIRECT_URIS` | no | Comma-separated extra connector callbacks, for example `https://client.example.com/callback`. Entries are trimmed, empty entries ignored, matched exactly (no wildcards or prefixes). `https` only, except `http` for `localhost` and `127.0.0.1`; no fragment or userinfo. An invalid entry stops startup. |
| `CLIENT_IP_HEADER` | no | Request header in which your reverse proxy or tunnel puts the client address. Turns on [per-client limits](#per-client-limits). Default unset. |
| `SUPABASE_URL` | yes | Supabase project URL. |
| `SUPABASE_KEY` | yes | Supabase secret key (`sb_secret_...`) or the legacy `service_role` key. Server-side only; never the anon or publishable key. Rotate it if exposed. |
| `PORT` | no | Host port for `docker compose` only. Default `8000`. |
| `BIND_ADDR` | no | Host interface the `docker compose` port is published on. Default unset: all interfaces (IPv4 and IPv6), same as before. Compose only; does not change the address the app listens on inside the container. |
| `IMAGE_TAG` | no | Local image tag for `docker compose` only. Default `latest`. |

## Run locally

```sh
cp .env.example .env   # then edit
uv venv && . .venv/bin/activate
uv pip install -r pyproject.toml
set -a; . ./.env; set +a
uvicorn main:app --host 127.0.0.1 --port 8000
```

## Run with Docker

```sh
cp .env.example .env   # then edit
docker compose up --build
```

The base image is pinned to `python:3.11.18-slim-trixie` in the `Dockerfile`, and
the `uv` image to `ghcr.io/astral-sh/uv:0.13.6`, each by tag and `@sha256` digest.
The digest decides what is pulled, so bumping either means editing both the tag
and the digest, then rebuilding. Use the digest of the multi-platform index, as
printed by `docker buildx imagetools inspect <image>:<tag>`. A pinned image gets
no security patches until its digest is bumped.

The image installs the exact dependency versions in `uv.lock`, the same ones the
tests run against, and the build fails if the lock does not match
`pyproject.toml`. After changing dependencies, run `uv lock` and commit the lock.

The runtime image does not include `setuptools` or `wheel`; they are removed
after the dependencies are installed.

The container runs as a non-root user (UID 1001) with a read-only root
filesystem, a `/tmp` tmpfs, all capabilities dropped, `no-new-privileges`, and a
`/healthz` healthcheck. Any future write path must use `/tmp` or a new, declared
volume.

`BIND_ADDR` sets the host interface the published port is bound to. It does not
change the address the app listens on inside the container. Unset (or empty),
the port is published on all interfaces (IPv4 and IPv6), exactly as before. Set
it to a specific LAN address (for example `192.0.2.10`) to allow LAN-only access
to the host port. Set it to `127.0.0.1` when a TLS reverse proxy or tunnel runs
on the same host and reaches the container through the host port on loopback. A
loopback bind breaks any proxy or tunnel that reaches the container through the
server's LAN address, because that address is no longer published. An IPv6
address must be written in brackets in compose (for example `[::1]`), or left
unset; a `::` value is not recommended because it publishes on all IPv6
interfaces.

Docker publishes ports with its own packet-filter rules, so a published port can
be reachable even when the host firewall (iptables or ufw) appears to block it.
This applies to a LAN-address `BIND_ADDR` as much as to the default, so restrict
access with the bind address or a firewall upstream of the host.

## Connect Claude

In Claude, add a custom connector:

- Remote MCP server URL: your `BASE_URL`
- OAuth Client ID: your `MCP_CLIENT_ID`
- OAuth Client Secret: your `MCP_CLIENT_SECRET`
- Leave the callback at its default (`https://claude.ai/api/mcp/auth_callback`).

To run a second connector client alongside it, list that client's callback in
`MCP_REDIRECT_URIS` (for example `https://client.example.com/callback`). Both
clients enter the same client ID and secret. Under `docker compose`,
`MCP_REDIRECT_URI` defaults to the Claude callback, so it stays allowed next to
the extra entries.

Why: sharing one pre-registered client across several connectors was a
deliberate choice. The exact-match list keeps open-redirect risk closed: a
`redirect_uri` that is not listed is never redirected to.

## First run

1. Open `<BASE_URL>/auth/login` in a browser, enter your `MCP_CLIENT_SECRET`
   in the form, and approve access at Oura to link your Oura account. Repeat
   this whenever you need to re-link.
2. `<BASE_URL>/healthz` returns a liveness response; point an uptime monitor
   at it.

If a data tool reports that Oura did not allow the request, the link lacks a
permission (named when Oura names it; otherwise the link may also have
expired): link again at `/auth/login`. An endpoint that refused a freshly
refreshed token does not cause another refresh for 5 minutes. The message
that the connection has expired means the token could not be refreshed.

## Connector tokens and persistence

The MCP endpoint (`POST /`) is stateless: it issues no `Mcp-Session-Id` and
needs none (one sent by a client is ignored), and `GET`, `HEAD` and `DELETE` on
`/` are not served. Every request is still checked for a valid bearer token:
without one, all of these methods return 401 with the `resource_metadata`
challenge (so an uptime check or smoke test can expect 401 on `GET /`), and an
authenticated `GET` or `HEAD` returns 405. Every 405 on `/` carries
`Allow: POST`. After an update that changes the
tools, a client may need to refresh its tool list.

The token endpoint (`POST /oauth/token`) supports the `authorization_code` and
`refresh_token` grants, both advertised in the discovery metadata. A code
exchange returns an access token (valid 1 hour) and a refresh token (valid 90
days). Presenting the refresh token with the same client credentials returns a
new access token and a new refresh token; the old refresh token stops working
(rotation) and the 90-day lifetime restarts on every refresh. Reusing an
already-rotated refresh token is rejected, ends that session and logs a warning
starting `Refresh token reuse detected` (client ID only, no token). A refresh
token only works for the client it was issued to. Errors are `invalid_client`,
`invalid_request`, `invalid_grant`, `unsupported_grant_type` and
`temporarily_unavailable` (see below), and token
responses are sent with `Cache-Control: no-store`. Token request bodies over
8 KiB get 413. A connector that supports
refresh therefore stays signed in without manual reconnects.

Only SHA-256 hashes of access and refresh tokens are stored, in the
`oura_connector_tokens` row of the existing `auth_store` table, so restarts and
redeploys keep sessions. Raw tokens are never stored or logged. The state is
read at startup; token checks use memory. Authorization codes stay in memory (5
minutes); expired ones are dropped, at most 1000 are kept pending (oldest first
out) and a `code_challenge` over 128 characters is rejected.

If the read fails, the server logs a warning and retries at most once every 10
seconds, when a token is checked, refreshed or issued. The read times out after
5 seconds. A token the server already holds in memory is accepted without
waiting, and requests with unknown tokens share a single retry and wait only for
the read, not for the write that follows it. Until a read succeeds
nothing is written, so tokens issued meanwhile are in memory only, and refreshing
a token the server does not have in memory returns 503
`temporarily_unavailable` rather than `invalid_grant`, so the client keeps it.
Once read, stored and new tokens are merged and saved. If a write fails, the
server logs a warning and keeps working in memory, so a restart may then require
reconnecting. A stored value that cannot be parsed is left untouched and not
retried.

Why Supabase and not a file: the container has a read-only root filesystem and
no volume, and Supabase is already required, so reusing `auth_store` needs no
new volume, table or setting.

To sign every connector session out, stop the container first (a running
container rewrites the row), delete that row, then start the container again:

```sql
delete from auth_store where mcp_name = 'oura_connector_tokens';
```

Rotating `MCP_CLIENT_SECRET` also blocks all refreshes; existing access tokens
then lapse within an hour.

## Tests

```sh
uv run --group dev pytest
```

The tests cover the token store, the token endpoint, a no-network app smoke
check (401 challenge, tool list, code and refresh flow) and the stateless
transport (restart, tool calls without a session, auth on every request),
including recovery after a failed token read, the read timeout, the per-client
limits, body size caps and what reaches logs and tool errors.

## Security notes

- Never commit `.env`.
- Logs carry no query strings, upstream response text or exception messages:
  Oura token errors log the status and a standard OAuth error code, other
  failures log the error type. Tool errors report at most the HTTP status.
- The container is hardened: non-root user, read-only root filesystem, no
  capabilities, and `no-new-privileges`.
- `MCP_CLIENT_SECRET` authenticates the connector client at `/oauth/token`
  (code exchange and refresh). Issued access and refresh tokens are also bearer
  credentials for the MCP endpoint. Keep the secret private and rotate it if
  exposed; rotation blocks new sign-ins and refreshes, and existing access
  tokens lapse within an hour.
- `/auth/login` shows a form and only starts the Oura link when the posted
  `MCP_CLIENT_SECRET` matches (constant-time comparison, short delay on a wrong
  value, the form body is never logged; bodies over 8 KiB get 413). At most five
  wrong attempts can be waiting out that delay at once; while they are, further
  attempts get 429 without the secret being checked. It then issues a random, single-use
  `state` valid for about 10 minutes and binds it to the browser with an
  HttpOnly, Secure, SameSite=Lax cookie. `/auth/callback` accepts the response
  only when the cookie and the `state` parameter match an unexpired, unused
  value, and rejects anything else with a 400 before exchanging the code. A
  pending `state` is used up as soon as it is presented, whatever the cookie. A
  failed exchange returns a generic message; the status and the error code (or
  the error type) go to the server log. Why:
  the state alone ties a callback to the browser that started it, and the
  secret ensures only the owner can start a link that replaces the stored Oura
  tokens. Pending states are in memory, so a restart during linking just means
  starting again. Serve the server over HTTPS (the cookie is Secure).
- A wrong secret at `/oauth/token` is answered after a short delay; a correct
  one is not delayed.
- Every `/auth` response, errors and redirects included, carries `no-store`,
  anti-framing, `nosniff` and `no-referrer` headers.
- Clients that share one client ID and secret cannot be revoked independently.
  Revoking one means rotating the shared secret, which signs out both. Removing
  a callback from `MCP_REDIRECT_URIS` only stops new authorisations; existing
  refresh tokens stay valid until rotation or expiry, because tokens are bound to
  the client, not to the callback.
- CORS allows any origin but not credentials (cookies). Clients send their
  token in the `Authorization` header, which is still allowed.
- Connector access and refresh tokens are stored only as SHA-256 hashes and
  survive restarts; see "Connector tokens and persistence".

### Per-client limits

With `CLIENT_IP_HEADER` set, requests carrying that header are limited by the
address in it (the last entry if there are several; IPv6 by /64):

- After 3 wrong secrets within 60 seconds, counted across `/oauth/token` and
  `/auth/login`, that client alone gets 429 with `Retry-After` on both until the
  window passes. Successful requests are never counted.
- A refresh request with a current refresh token and the right client secret is
  not held back by that block. After 3 wrong secrets sent with one token inside
  the window, the token no longer gets past it.
- A client keeps at most 20 authorization codes pending; a further one drops
  only its own oldest.

Without the setting, or for a request without the header, neither limit applies.
Set it only to a header your proxy overwrites: anyone who can reach the server
directly can put any address in it. Clients behind one shared address also share
one limit, so abuse from that address can briefly block new sign-ins there.
