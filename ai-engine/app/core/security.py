"""Only the XenoNet backend may call the AI engine.

Every request must carry the shared internal token in a header. We compare
with hmac.compare_digest so the check takes the same time whether the token
is almost right or completely wrong (prevents timing attacks).
"""
import hmac

from fastapi import Header, HTTPException, status

from app.core.config import settings


def require_internal_token(x_xenonet_internal_token: str | None = Header(default=None)) -> None:
    if not x_xenonet_internal_token or not hmac.compare_digest(
        x_xenonet_internal_token, settings.internal_token
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid internal token")
