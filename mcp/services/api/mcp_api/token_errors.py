"""Provider-neutral token validation constants and exceptions."""
from __future__ import annotations

MAX_TOKEN_LENGTH = 8192


class InvalidTokenError(Exception):
    """Raised when an access token fails validation or verification.

    Messages are intentionally generic and never include raw token text,
    decoded headers/claims, or key material.
    """
