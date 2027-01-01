"""Bounded HTTPS JWKS retrieval and caching with key rotation and outage handling.

Fail-closed by default:
- Rejects non-HTTPS URLs (unless ``allow_insecure_loopback=True`` is explicitly
  passed for local disposable test servers).
- Disables HTTP redirects and caps response size and timeout.
- Supports automatic key rotation: unknown ``kid`` triggers a cooldown-bounded
  refresh.
- During a transient upstream outage, serves stale-but-previously-verified keys
  only up to ``max_stale_seconds``; on cold start or beyond max staleness, fails
  closed with :class:`JWKSFetchError`.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
import json
import threading
import time
from typing import Any
from urllib.parse import urlparse

import httpx

DEFAULT_JWKS_TTL_SECONDS = 3600
DEFAULT_REFRESH_COOLDOWN_SECONDS = 30
DEFAULT_MAX_STALE_SECONDS = 86400
DEFAULT_MAX_BODY_BYTES = 65_536
DEFAULT_TIMEOUT_SECONDS = 5.0
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_DEV_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "disposable-idp"})


class JWKSFetchError(Exception):
    """Raised when JWKS cannot be retrieved and no valid cached copy exists."""


def _validate_url(
    url: str,
    *,
    allow_insecure_loopback: bool,
    allow_insecure_local_hosts: bool = False,
) -> None:
    if not isinstance(url, str) or not url or url.strip() != url:
        raise ValueError("JWKS URL must be a non-empty URL string")
    parsed = urlparse(url)
    if not parsed.hostname or parsed.query or parsed.fragment:
        raise ValueError("JWKS URL must have a valid hostname and no query/fragment")
    if parsed.scheme == "https":
        return
    if allow_insecure_loopback and parsed.scheme == "http" and parsed.hostname in _LOOPBACK_HOSTS:
        return
    if allow_insecure_local_hosts and parsed.scheme == "http" and parsed.hostname in _DEV_LOCAL_HOSTS:
        return
    raise ValueError("JWKS URL must use https://")


def _validate_jwks_payload(data: Any) -> dict[str, Any]:
    if not isinstance(data, Mapping) or not isinstance(data.get("keys"), list):
        raise JWKSFetchError("JWKS payload must be an object containing a 'keys' list")
    cleaned_keys: list[dict[str, Any]] = []
    for entry in data["keys"]:
        if isinstance(entry, Mapping):
            cleaned_keys.append(dict(entry))
    return {"keys": cleaned_keys}


def _default_http_get(url: str, timeout: float, max_bytes: int) -> dict[str, Any]:
    with httpx.Client(follow_redirects=False, timeout=timeout) as client:
        with client.stream("GET", url, headers={"Accept": "application/json"}) as resp:
            if resp.status_code != 200:
                raise JWKSFetchError("JWKS endpoint returned a non-200 status")
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise JWKSFetchError("JWKS response exceeded maximum allowed size")
                chunks.append(chunk)
    try:
        raw = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise JWKSFetchError("JWKS response was not valid JSON") from None
    return _validate_jwks_payload(raw)


def discover_jwks_uri(
    issuer: str,
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    allow_insecure_loopback: bool = False,
    http_get: Callable[[str, float, int], dict[str, Any]] | None = None,
) -> str:
    """Discover ``jwks_uri`` from an OAuth/OIDC issuer's openid-configuration."""
    _validate_url(issuer, allow_insecure_loopback=allow_insecure_loopback)
    base = issuer.rstrip("/")
    config_url = f"{base}/.well-known/openid-configuration"
    if http_get is None:
        with httpx.Client(follow_redirects=False, timeout=timeout_seconds) as client:
            with client.stream("GET", config_url, headers={"Accept": "application/json"}) as resp:
                if resp.status_code != 200:
                    raise JWKSFetchError("OIDC discovery endpoint returned a non-200 status")
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > max_body_bytes:
                        raise JWKSFetchError("OIDC discovery document exceeded maximum size")
                    chunks.append(chunk)
        try:
            doc = json.loads(b"".join(chunks).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise JWKSFetchError("OIDC discovery document was not valid JSON") from None
    else:
        doc = http_get(config_url, timeout_seconds, max_body_bytes)
    if not isinstance(doc, Mapping) or not isinstance(doc.get("jwks_uri"), str):
        raise JWKSFetchError("OIDC discovery document is missing jwks_uri")
    jwks_uri = doc["jwks_uri"].strip()
    _validate_url(jwks_uri, allow_insecure_loopback=allow_insecure_loopback)
    return jwks_uri


class JWKSCache:
    """Thread-safe bounded JWKS cache supporting rotation and outage fallback."""

    def __init__(
        self,
        *,
        jwks_url: str | None = None,
        static_jwks: Mapping[str, Any] | None = None,
        ttl_seconds: int = DEFAULT_JWKS_TTL_SECONDS,
        refresh_cooldown_seconds: int = DEFAULT_REFRESH_COOLDOWN_SECONDS,
        max_stale_seconds: int = DEFAULT_MAX_STALE_SECONDS,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        allow_insecure_loopback: bool = False,
        allow_insecure_local_hosts: bool = False,
        http_get: Callable[[str, float, int], dict[str, Any]] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if jwks_url is None and static_jwks is None:
            raise ValueError("Either jwks_url or static_jwks must be provided")
        if jwks_url is not None:
            _validate_url(
                jwks_url,
                allow_insecure_loopback=allow_insecure_loopback,
                allow_insecure_local_hosts=allow_insecure_local_hosts,
            )
        if ttl_seconds <= 0 or refresh_cooldown_seconds < 0 or max_stale_seconds < 0:
            raise ValueError("Cache durations must be valid non-negative values (ttl > 0)")

        self._url = jwks_url
        self._static = _validate_jwks_payload(static_jwks) if static_jwks is not None else None
        self._ttl = ttl_seconds
        self._cooldown = refresh_cooldown_seconds
        self._max_stale = max_stale_seconds
        self._timeout = timeout_seconds
        self._max_body = max_body_bytes
        self._http_get = http_get or _default_http_get
        self._clock = clock

        self._lock = threading.Lock()
        self._cached: dict[str, Any] | None = dict(self._static) if self._static is not None else None
        self._cached_at: float = self._clock() if self._static is not None else 0.0
        self._last_attempt_at: float = -1e9
        self._last_error: str | None = None
        self._refresh_count: int = 0

    @staticmethod
    def _has_kid(jwks: Mapping[str, Any], kid: str) -> bool:
        return any(
            isinstance(entry, Mapping) and entry.get("kid") == kid
            for entry in jwks.get("keys", ())
        )

    def _fetch_locked(self, now: float) -> dict[str, Any]:
        assert self._url is not None
        self._last_attempt_at = now
        try:
            fresh = _validate_jwks_payload(self._http_get(self._url, self._timeout, self._max_body))
        except JWKSFetchError:
            self._last_error = "jwks_fetch_failed"
            if self._cached is not None and (now - self._cached_at) <= self._max_stale:
                return self._cached
            raise
        except Exception:
            self._last_error = "jwks_fetch_failed"
            if self._cached is not None and (now - self._cached_at) <= self._max_stale:
                return self._cached
            raise JWKSFetchError("Failed to fetch JWKS and no fresh cached copy is available") from None
        self._cached = fresh
        self._cached_at = now
        self._last_error = None
        self._refresh_count += 1
        return fresh

    def get_jwks(self, *, force_refresh: bool = False) -> dict[str, Any]:
        if self._static is not None:
            return self._static
        now = self._clock()
        with self._lock:
            is_fresh = self._cached is not None and (now - self._cached_at) < self._ttl
            cooldown_elapsed = (now - self._last_attempt_at) >= self._cooldown
            if is_fresh and not force_refresh:
                return self._cached  # type: ignore[return-value]
            if force_refresh and not cooldown_elapsed and self._cached is not None:
                return self._cached
            if not is_fresh and self._cached is not None and not cooldown_elapsed:
                if (now - self._cached_at) <= self._max_stale:
                    return self._cached
            return self._fetch_locked(now)

    def get_jwks_for_kid(self, kid: str) -> dict[str, Any]:
        """Return cached JWKS containing ``kid``, triggering a bounded refresh if missing."""
        jwks = self.get_jwks(force_refresh=False)
        if self._static is not None or self._has_kid(jwks, kid):
            return jwks
        return self.get_jwks(force_refresh=True)

    def status_snapshot(self) -> dict[str, Any]:
        """Privacy-safe cache status for readiness/metrics (never exposes key material)."""
        now = self._clock()
        with self._lock:
            has_cache = self._cached is not None
            return {
                "mode": "static" if self._static is not None else "remote",
                "cached": has_cache,
                "key_count": len(self._cached.get("keys", ())) if self._cached else 0,
                "cache_age_seconds": round(max(0.0, now - self._cached_at), 2) if has_cache else None,
                "refresh_count": self._refresh_count,
                "degraded": self._last_error is not None,
            }
