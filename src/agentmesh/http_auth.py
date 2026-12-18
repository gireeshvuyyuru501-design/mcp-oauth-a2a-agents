"""ASGI bearer-token middleware used in front of the A2A worker agent."""

from __future__ import annotations

import json
import uuid

from .audit import AuditLog
from .context import caller_var, trace_id_var
from .tokens import JWTVerifier, TokenError, scopes_of


async def _reject(send, status: int, error: str, description: str, www: str | None = None) -> None:
    body = json.dumps({"error": error, "error_description": description}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    if www:
        headers.append((b"www-authenticate", www.encode()))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class TraceMiddleware:
    """Copies the X-Trace-Id header into a context variable so audit records can be correlated."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        token = trace_id_var.set((headers.get("x-trace-id") or "-")[:64])
        try:
            return await self.app(scope, receive, send)
        finally:
            trace_id_var.reset(token)


class BearerAuthMiddleware:
    """Requires a valid JWT with `required_scope`, except GETs to `public_paths` (the agent card)."""

    def __init__(self, app, verifier: JWTVerifier, required_scope: str, public_paths: set[str], audit: AuditLog):
        self.app = app
        self.verifier = verifier
        self.required_scope = required_scope
        self.public_paths = public_paths
        self.audit = audit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        trace = (headers.get("x-trace-id") or uuid.uuid4().hex[:12])[:64]
        trace_token = trace_id_var.set(trace)
        try:
            if scope["method"] == "GET" and scope["path"] in self.public_paths:
                return await self.app(scope, receive, send)

            auth = headers.get("authorization", "")
            if not auth.lower().startswith("bearer "):
                self.audit.write("agent_request_rejected", trace, reason="missing_token", path=scope["path"])
                return await _reject(send, 401, "invalid_token", "Bearer token required.", 'Bearer error="invalid_token"')
            try:
                claims = await self.verifier.verify(auth[7:].strip())
            except TokenError as exc:
                self.audit.write("agent_request_rejected", trace, reason="invalid_token", detail=str(exc)[:120])
                return await _reject(send, 401, "invalid_token", "Invalid or expired token.", 'Bearer error="invalid_token"')
            if self.required_scope not in scopes_of(claims):
                self.audit.write(
                    "agent_request_rejected", trace, reason="insufficient_scope", caller=claims["sub"],
                    required_scope=self.required_scope,
                )
                return await _reject(
                    send, 403, "insufficient_scope", "Token lacks the required scope.",
                    f'Bearer error="insufficient_scope", scope="{self.required_scope}"',
                )
            caller_token = caller_var.set(claims["sub"])
            try:
                return await self.app(scope, receive, send)
            finally:
                caller_var.reset(caller_token)
        finally:
            trace_id_var.reset(trace_token)
