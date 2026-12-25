"""Supabase access-token verification for protected API endpoints."""

from __future__ import annotations

import logging
import os
from functools import lru_cache
from typing import Any

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from jwt.exceptions import PyJWTError

logger = logging.getLogger(__name__)


bearer_scheme = HTTPBearer(auto_error=False)


@lru_cache(maxsize=1)
def get_jwks_client() -> PyJWKClient:
    """Create a cached client for Supabase's public signing keys."""
    supabase_url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")

    if not supabase_url:
        raise RuntimeError("SUPABASE_URL is not configured.")

    return PyJWKClient(
        f"{supabase_url}/auth/v1/.well-known/jwks.json",
        cache_keys=True,
        lifespan=300,
        timeout=5,
    )


def verify_access_token(token: str) -> dict[str, Any]:
    """Verify a Supabase JWT and return its trusted claims."""
    supabase_url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")

    if not supabase_url:
        raise RuntimeError("SUPABASE_URL is not configured.")

    try:
        signing_key = get_jwks_client().get_signing_key_from_jwt(token)

        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["ES256", "RS256", "EdDSA"],
            audience="authenticated",
            issuer=f"{supabase_url}/auth/v1",
            options={"require": ["exp", "sub", "iss", "aud"]},
        )

        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise PyJWTError("Missing subject claim.")

        return claims

    except PyJWTError as exc:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any]:
    """Require a valid Supabase access token."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        return verify_access_token(credentials.credentials)

    except HTTPException:
        raise

    except Exception:
        logger.exception("Supabase authentication verification failed")
        raise HTTPException(
            status_code=503,
            detail="Authentication verification is temporarily unavailable.",
        )


def get_optional_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any] | None:
    """Allow public scans while verifying any supplied bearer token."""
    if credentials is None:
        return None

    if credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid authorization scheme.")

    return verify_access_token(credentials.credentials)
