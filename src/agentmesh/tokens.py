"""JWT issuing and verification (RS256 only, audience-bound, short-lived)."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from typing import Awaitable, Callable

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ALGORITHM = "RS256"


class TokenError(Exception):
    """The token is missing, malformed, expired, or not meant for this service."""


@dataclass
class KeyPair:
    private_key: rsa.RSAPrivateKey
    kid: str

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(rsa.generate_private_key(public_exponent=65537, key_size=2048), uuid.uuid4().hex[:8])

    def public_jwk(self) -> dict:
        jwk = json.loads(RSAAlgorithm.to_jwk(self.private_key.public_key()))
        jwk.update(kid=self.kid, use="sig", alg=ALGORITHM)
        return jwk

    def jwks(self) -> dict:
        return {"keys": [self.public_jwk()]}


def issue_token(
    key: KeyPair,
    *,
    issuer: str,
    subject: str,
    audience: str,
    scopes: list[str],
    ttl: int = 300,
    now: float | None = None,
) -> str:
    issued = int(now if now is not None else time.time())
    claims = {
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "scope": " ".join(scopes),
        "iat": issued,
        "nbf": issued,
        "exp": issued + ttl,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, key.private_key, algorithm=ALGORITHM, headers={"kid": key.kid})


JWKSFetcher = Callable[[], Awaitable[dict]]


class JWTVerifier:
    """Validates signature, issuer, audience and expiry. Algorithm is pinned to RS256."""

    def __init__(
        self,
        issuer: str,
        audience: str,
        fetch_jwks: JWKSFetcher,
        cache_seconds: int = 300,
        min_refresh_seconds: int = 30,
        leeway: int = 5,
    ):
        self.issuer = issuer
        self.audience = audience
        self._fetch = fetch_jwks
        self._cache_seconds = cache_seconds
        self._min_refresh = min_refresh_seconds
        self._leeway = leeway
        self._jwks: dict | None = None
        self._fetched_at = 0.0

    async def _public_key(self, kid: str | None):
        if not kid:
            raise TokenError("token has no key id")
        for attempt in (0, 1):
            age = time.time() - self._fetched_at
            stale = self._jwks is None or age > self._cache_seconds
            # On an unknown kid, refresh once, but not more often than min_refresh (blocks refresh floods).
            unknown_kid_refresh = attempt == 1 and age > self._min_refresh
            if stale or unknown_kid_refresh:
                self._jwks = await self._fetch()
                self._fetched_at = time.time()
            for jwk in (self._jwks or {}).get("keys", []):
                if jwk.get("kid") == kid:
                    return RSAAlgorithm.from_jwk(json.dumps(jwk))
        raise TokenError("unknown signing key")

    async def verify(self, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise TokenError("malformed token") from exc
        if header.get("alg") != ALGORITHM:
            raise TokenError("unsupported algorithm")
        key = await self._public_key(header.get("kid"))
        try:
            return jwt.decode(
                token,
                key=key,
                algorithms=[ALGORITHM],
                audience=self.audience,
                issuer=self.issuer,
                leeway=self._leeway,
                options={"require": ["exp", "iat", "iss", "sub", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise TokenError(f"{type(exc).__name__}: {exc}") from exc


def scopes_of(claims: dict) -> list[str]:
    return [s for s in str(claims.get("scope", "")).split(" ") if s]
