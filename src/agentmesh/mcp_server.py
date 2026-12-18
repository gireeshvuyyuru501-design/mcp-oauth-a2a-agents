"""MCP resource server: ticket tools protected by OAuth bearer tokens with per-tool scopes.

  tickets:read   -> list_tickets, get_ticket
  tickets:write  -> add_ticket_note

Transport-level: every request needs a valid JWT (signature, issuer, audience = this server's URL, expiry).
Tool-level: each tool checks its own scope, so a token that can read cannot write.
"""

from __future__ import annotations

import copy
import warnings

from mcp.server import MCPServer
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver.exceptions import ToolError

from .audit import AuditLog
from .context import trace_id_var
from .tokens import JWTVerifier, TokenError, scopes_of

SEED_TICKETS = {
    "T-1001": {"title": "VPN drops every hour", "status": "open", "priority": "high", "notes": []},
    "T-1002": {"title": "Laptop battery swelling", "status": "in_progress", "priority": "high", "notes": []},
    "T-1003": {"title": "Password reset request", "status": "closed", "priority": "low", "notes": []},
}


class JWTTokenVerifier:
    """Adapts our JWT verifier to the MCP SDK's TokenVerifier protocol."""

    def __init__(self, verifier: JWTVerifier):
        self._verifier = verifier

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = await self._verifier.verify(token)
        except TokenError:
            return None
        return AccessToken(
            token=token,
            client_id=claims["sub"],
            scopes=scopes_of(claims),
            expires_at=int(claims["exp"]),
            resource=self._verifier.audience,
            subject=claims["sub"],
            claims={"iss": claims["iss"], "jti": claims.get("jti")},
        )


def create_mcp_server(
    resource_url: str,
    issuer_url: str,
    verifier: JWTVerifier,
    audit: AuditLog,
    tickets: dict | None = None,
) -> MCPServer:
    store = copy.deepcopy(tickets if tickets is not None else SEED_TICKETS)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        server = MCPServer(
            "tickets",
            token_verifier=JWTTokenVerifier(verifier),
            auth=AuthSettings(
                issuer_url=issuer_url,
                resource_server_url=resource_url,
                validate_token_resource=True,
            ),
        )

    def caller_for(scope: str, tool: str, **details) -> AccessToken:
        token = get_access_token()
        trace = trace_id_var.get()
        who = token.client_id if token else "anonymous"
        if token is None or scope not in token.scopes:
            audit.write("tool_denied", trace, tool=tool, client=who, required_scope=scope, **details)
            raise ToolError(f"Missing required scope: {scope}")
        audit.write("tool_allowed", trace, tool=tool, client=who, scope=scope, **details)
        return token

    @server.tool()
    def list_tickets(status: str | None = None) -> dict:
        """List tickets, optionally filtered by status (open, in_progress, closed). Needs tickets:read."""
        caller_for("tickets:read", "list_tickets", status=status)
        items = [
            {"id": tid, "title": t["title"], "status": t["status"], "priority": t["priority"]}
            for tid, t in store.items()
            if status is None or t["status"] == status
        ]
        return {"tickets": items}

    @server.tool()
    def get_ticket(ticket_id: str) -> dict:
        """Get one ticket by id, for example T-1001. Needs tickets:read."""
        caller_for("tickets:read", "get_ticket", ticket_id=ticket_id)
        ticket = store.get(ticket_id)
        if ticket is None:
            raise ToolError(f"Ticket {ticket_id} not found")
        return {"id": ticket_id, **ticket}

    @server.tool()
    def add_ticket_note(ticket_id: str, note: str) -> dict:
        """Append a note to a ticket. Needs tickets:write."""
        caller_for("tickets:write", "add_ticket_note", ticket_id=ticket_id)
        if ticket_id not in store:
            raise ToolError(f"Ticket {ticket_id} not found")
        store[ticket_id]["notes"].append(note[:500])
        return {"id": ticket_id, "notes": len(store[ticket_id]["notes"])}

    return server
