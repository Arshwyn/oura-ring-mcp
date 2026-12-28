"""Parsing and validation of the allowed connector redirect URIs."""
from urllib.parse import urlsplit

DEFAULT_MCP_REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"
LOCAL_HOSTS = ("localhost", "127.0.0.1")


def _split_entries(raw):
    return [entry.strip() for entry in (raw or "").split(",") if entry.strip()]


def _validate(uri, var):
    """Raise ValueError naming the problem class and env var, never the secret.

    The URI itself is echoed only when it carries no userinfo.
    """
    if "*" in uri:
        raise ValueError(f"{var}: wildcards are not allowed")
    if "#" in uri:
        raise ValueError(f"{var}: redirect URI must not contain a fragment")
    try:
        parts = urlsplit(uri)
        host = parts.hostname
        parts.port  # raises ValueError when non-numeric or out of range
        has_userinfo = parts.username is not None or parts.password is not None
    except ValueError:
        raise ValueError(f"{var}: entry is not a valid URL") from None
    if has_userinfo or "@" in parts.netloc:
        raise ValueError(f"{var}: redirect URI contains userinfo")
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"{var}: scheme must be https: {uri}")
    if not host:
        raise ValueError(f"{var}: redirect URI has no host: {uri}")
    if parts.scheme == "http" and host not in LOCAL_HOSTS:
        raise ValueError(f"{var}: http is only allowed for localhost or 127.0.0.1: {uri}")


def parse_mcp_redirect_uris(single, multi):
    """Return the frozenset of allowed connector redirect URIs.

    The union of the single value and the comma-separated list; the default
    applies only when neither yields an entry. Entries are trimmed but never
    otherwise normalised: matching is exact string equality.
    """
    entries = [(u, "MCP_REDIRECT_URI") for u in _split_entries(single)]
    entries += [(u, "MCP_REDIRECT_URIS") for u in _split_entries(multi)]
    if not entries:
        return frozenset({DEFAULT_MCP_REDIRECT_URI})
    for uri, var in entries:
        _validate(uri, var)
    return frozenset(u for u, _ in entries)
