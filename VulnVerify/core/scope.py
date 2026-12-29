"""Explicit hostname allowlist checks."""

import json
from pathlib import Path
from urllib.parse import urlsplit


class ScopeError(ValueError):
    """Raised for invalid scope configuration or out-of-scope URLs."""


def load_scope(path: str | Path) -> tuple[set[str], int]:
    file_path = Path(path)
    try:
        config = json.loads(file_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScopeError(
            f"Scope file not found: {file_path}. Copy scope.example.json to scope.json."
        ) from exc
    except json.JSONDecodeError as exc:
        raise ScopeError(f"Invalid scope JSON: {exc}") from exc

    hosts = config.get("allowed_hosts")
    if not isinstance(hosts, list) or not hosts:
        raise ScopeError("'allowed_hosts' must be a non-empty list.")

    clean_hosts = {str(host).strip().lower().rstrip(".") for host in hosts if str(host).strip()}
    if not clean_hosts:
        raise ScopeError("No valid hostnames found in allowed_hosts.")

    timeout = config.get("timeout_seconds", 5)
    if not isinstance(timeout, int) or not 1 <= timeout <= 15:
        raise ScopeError("'timeout_seconds' must be an integer from 1 to 15.")

    return clean_hosts, timeout


def hostname_for_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise ScopeError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise ScopeError(f"URL has no valid hostname: {url}")
    if parsed.username or parsed.password:
        raise ScopeError("URLs containing embedded credentials are not supported.")
    return parsed.hostname.lower().rstrip(".")


def ensure_in_scope(url: str, allowed_hosts: set[str]) -> str:
    host = hostname_for_url(url)
    if host not in allowed_hosts:
        raise ScopeError(f"Out of scope: {host} is not explicitly allowlisted.")
    return host
