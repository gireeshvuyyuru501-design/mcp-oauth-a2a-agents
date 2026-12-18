import asyncio
import base64
import json
import time

import jwt
import pytest

from agentmesh.tokens import JWTVerifier, KeyPair, TokenError, issue_token, scopes_of

ISS, AUD = "http://auth.test", "http://api.test"


def make(key, calls=None):
    async def fetch():
        if calls is not None:
            calls.append(1)
        return key.jwks()

    return JWTVerifier(ISS, AUD, fetch)


def verify(verifier, token):
    return asyncio.run(verifier.verify(token))


def token_for(key, **kw):
    args = dict(issuer=ISS, subject="svc", audience=AUD, scopes=["a", "b"])
    args.update(kw)
    return issue_token(key, **args)


def test_valid_token_round_trip():
    key = KeyPair.generate()
    claims = verify(make(key), token_for(key))
    assert claims["sub"] == "svc" and scopes_of(claims) == ["a", "b"]


def test_expired_token_is_rejected():
    key = KeyPair.generate()
    with pytest.raises(TokenError):
        verify(make(key), token_for(key, ttl=60, now=time.time() - 3600))


def test_wrong_audience_is_rejected():
    key = KeyPair.generate()
    with pytest.raises(TokenError):
        verify(make(key), token_for(key, audience="http://other.test"))


def test_wrong_issuer_is_rejected():
    key = KeyPair.generate()
    with pytest.raises(TokenError):
        verify(make(key), token_for(key, issuer="http://evil.test"))


def test_token_signed_by_another_key_is_rejected():
    good, attacker = KeyPair.generate(), KeyPair.generate()
    attacker.kid = good.kid  # attacker copies the key id
    with pytest.raises(TokenError):
        verify(make(good), token_for(attacker))


def test_tampered_payload_is_rejected():
    key = KeyPair.generate()
    header, payload, sig = token_for(key).split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims["scope"] = "tickets:write"
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    with pytest.raises(TokenError):
        verify(make(key), f"{header}.{forged}.{sig}")


def test_alg_none_is_rejected():
    key = KeyPair.generate()
    unsigned = jwt.encode(
        {"iss": ISS, "sub": "x", "aud": AUD, "iat": 1, "exp": 9999999999}, key=None, algorithm="none",
        headers={"kid": key.kid},
    )
    with pytest.raises(TokenError, match="algorithm"):
        verify(make(key), unsigned)


def test_hs256_with_public_key_is_rejected():
    # Classic algorithm-confusion attack: sign with HMAC using the public key text as the secret.
    # Built by hand because PyJWT itself refuses to sign HMAC with an asymmetric-looking key.
    import hashlib
    import hmac

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    key = KeyPair.generate()
    header = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": key.kid}).encode())
    body = b64(json.dumps({"iss": ISS, "sub": "x", "aud": AUD, "iat": 1, "exp": 9999999999,
                           "scope": "tickets:write"}).encode())
    signing_input = f"{header}.{body}".encode()
    secret = json.dumps(key.public_jwk()).encode()
    forged = f"{header}.{body}.{b64(hmac.new(secret, signing_input, hashlib.sha256).digest())}"
    with pytest.raises(TokenError, match="algorithm"):
        verify(make(key), forged)


def test_garbage_is_rejected():
    with pytest.raises(TokenError):
        verify(make(KeyPair.generate()), "not-a-jwt")


def test_unknown_key_id_is_rejected():
    key = KeyPair.generate()
    other = KeyPair.generate()
    with pytest.raises(TokenError, match="unknown signing key"):
        verify(make(key), token_for(other))


def test_jwks_is_cached_between_verifications():
    key = KeyPair.generate()
    calls: list[int] = []
    verifier = make(key, calls)
    for _ in range(3):
        verify(verifier, token_for(key))
    assert len(calls) == 1
