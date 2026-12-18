"""A small OAuth 2.0 authorization server for the demo (client credentials grant).

Implements the parts that matter for agent-to-agent and agent-to-tool access:
  - client authentication (client_secret_post or HTTP Basic), secrets stored only as SHA-256 digests
  - scope allow-list per client
  - audience binding through the RFC 8707 `resource` parameter (the token's `aud`)
  - short-lived RS256 JWTs, JWKS endpoint and RFC 8414 metadata

In production use a real identity provider (Auth0, Okta, Entra ID, Keycloak). This server exists so the
whole flow can run and be tested on one machine without an external account.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from dataclasses import dataclass
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .tokens import KeyPair, issue_token

_DUMMY_DIGEST = hashlib.sha256(b"no-such-client").hexdigest()


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ClientRecord:
    secret_digest: str
    scopes: frozenset[str]
    audiences: frozenset[str]

    @classmethod
    def create(cls, secret: str, scopes: list[str], audiences: list[str]) -> "ClientRecord":
        return cls(hash_secret(secret), frozenset(scopes), frozenset(audiences))


def _error(status: int, code: str, description: str, headers: dict | None = None) -> JSONResponse:
    hdrs = {"Cache-Control": "no-store", "Pragma": "no-cache", **(headers or {})}
    return JSONResponse({"error": code, "error_description": description}, status_code=status, headers=hdrs)


def create_auth_app(key: KeyPair, issuer: str, clients: dict[str, ClientRecord], token_ttl: int = 300) -> FastAPI:
    app = FastAPI(title="agentmesh-auth", docs_url=None, redoc_url=None)

    @app.get("/.well-known/jwks.json")
    async def jwks():
        return key.jwks()

    @app.get("/.well-known/oauth-authorization-server")
    async def metadata():
        return {
            "issuer": issuer,
            "token_endpoint": f"{issuer}/oauth/token",
            "jwks_uri": f"{issuer}/.well-known/jwks.json",
            "grant_types_supported": ["client_credentials"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "response_types_supported": [],
            "scopes_supported": sorted({s for c in clients.values() for s in c.scopes}),
        }

    @app.post("/oauth/token")
    async def token(request: Request):
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode("utf-8", "replace")).items()}

        client_id, client_secret = form.get("client_id"), form.get("client_secret")
        basic = request.headers.get("authorization", "")
        if basic.lower().startswith("basic "):
            try:
                client_id, _, client_secret = base64.b64decode(basic[6:]).decode().partition(":")
            except Exception:
                return _error(401, "invalid_client", "Malformed Basic credentials.", {"WWW-Authenticate": "Basic"})

        record = clients.get(client_id or "")
        presented = hash_secret(client_secret or "")
        expected = record.secret_digest if record else _DUMMY_DIGEST  # same work for unknown clients
        if not hmac.compare_digest(presented, expected) or record is None:
            return _error(401, "invalid_client", "Client authentication failed.", {"WWW-Authenticate": "Basic"})

        if form.get("grant_type") != "client_credentials":
            return _error(400, "unsupported_grant_type", "Only client_credentials is supported.")

        requested = [s for s in form.get("scope", "").split(" ") if s]
        if not requested or not set(requested) <= record.scopes:
            return _error(400, "invalid_scope", "Requested scope is not allowed for this client.")

        audience = form.get("resource", "")
        if audience not in record.audiences:
            return _error(400, "invalid_target", "Requested resource is not allowed for this client.")

        access_token = issue_token(
            key, issuer=issuer, subject=client_id, audience=audience, scopes=requested, ttl=token_ttl
        )
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": token_ttl,
                "scope": " ".join(requested),
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    return app
