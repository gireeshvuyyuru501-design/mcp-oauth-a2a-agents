"""Ticket Agent: an A2A server that answers ticket questions by calling the OAuth-protected MCP server.

Two separate identities are involved:
  - callers of this agent present a token with audience = this agent and scope `agent:invoke`
  - this agent calls MCP with ITS OWN token (scope `tickets:read` only), so it cannot write tickets even if asked
"""

from __future__ import annotations

import json
import re

import httpx2
from a2a.helpers import get_message_text, new_task_from_user_message, new_text_message, new_text_part
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill, TaskState
from a2a.utils.constants import AGENT_CARD_WELL_KNOWN_PATH
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from starlette.applications import Starlette
from starlette.middleware import Middleware

from .audit import AuditLog
from .context import caller_var, trace_id_var
from .http_auth import BearerAuthMiddleware
from .token_client import TokenProvider
from .tokens import JWTVerifier

_TICKET_ID = re.compile(r"\bT-\d{3,6}\b", re.IGNORECASE)


class McpToolError(Exception):
    pass


async def call_mcp_tool(mcp_url: str, token: str, tool: str, arguments: dict, trace_id: str) -> dict:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}", "X-Trace-Id": trace_id})
    try:
        async with Client(streamable_http_client(mcp_url, http_client=http)) as client:
            result = await client.call_tool(tool, arguments)
    finally:
        await http.aclose()
    text = " ".join(getattr(c, "text", "") for c in result.content)
    if result.is_error:
        raise McpToolError(text or "tool call failed")
    if result.structured_content:
        return result.structured_content
    try:  # dict-returning tools arrive as JSON text
        return json.loads(text)
    except ValueError as exc:
        raise McpToolError("tool returned an unexpected result") from exc


class TicketAgentExecutor(AgentExecutor):
    def __init__(self, mcp_url: str, token_provider: TokenProvider, audit: AuditLog):
        self.mcp_url = mcp_url
        self.tokens = token_provider
        self.audit = audit

    async def _reply(self, updater: TaskUpdater, state: TaskState, text: str) -> None:
        await updater.add_artifact(parts=[new_text_part(text=text, media_type="text/plain")])
        await updater.update_status(state=state, message=new_text_message(text))

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        task = context.current_task or new_task_from_user_message(context.message)
        if not context.current_task:
            await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue=event_queue, task_id=task.id, context_id=task.context_id)
        await updater.update_status(state=TaskState.TASK_STATE_WORKING, message=new_text_message("Working..."))

        text = get_message_text(context.message) or ""
        trace = trace_id_var.get()
        self.audit.write("agent_task_received", trace, caller=caller_var.get(), text=text[:200])
        ticket = _TICKET_ID.search(text)
        wants_note = bool(re.search(r"\b(add|append|write)\b.*\bnote\b", text, re.IGNORECASE))

        try:
            token = await self.tokens.get(audience=self.mcp_url, scopes=["tickets:read"])
            if wants_note and ticket:
                # Deliberately attempted with the read-only token: the MCP server must refuse it.
                note = text.split("note", 1)[1].strip(" :-") or "(empty)"
                data = await call_mcp_tool(
                    self.mcp_url, token, "add_ticket_note", {"ticket_id": ticket.group(0).upper(), "note": note}, trace
                )
                reply = f"Added note to {data['id']}."
            elif ticket:
                data = await call_mcp_tool(self.mcp_url, token, "get_ticket", {"ticket_id": ticket.group(0).upper()}, trace)
                reply = f"{data['id']}: {data['title']} (status: {data['status']}, priority: {data['priority']})."
            else:
                status = next((s for s in ("open", "in_progress", "closed") if s.replace("_", " ") in text.lower()), None)
                data = await call_mcp_tool(self.mcp_url, token, "list_tickets", {"status": status} if status else {}, trace)
                lines = [f"{t['id']}: {t['title']} ({t['status']})" for t in data["tickets"]]
                reply = "\n".join(lines) or "No tickets found."
            self.audit.write("agent_task_completed", trace, caller=caller_var.get())
            await self._reply(updater, TaskState.TASK_STATE_COMPLETED, reply)
        except McpToolError as exc:
            self.audit.write("agent_task_failed", trace, caller=caller_var.get(), reason=str(exc)[:200])
            await self._reply(updater, TaskState.TASK_STATE_FAILED, f"The ticket system refused the request: {exc}")
        except Exception as exc:  # token or network problems
            self.audit.write("agent_task_failed", trace, caller=caller_var.get(), reason=type(exc).__name__)
            await self._reply(updater, TaskState.TASK_STATE_FAILED, "The ticket system could not be reached.")

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        raise NotImplementedError("Cancel is not supported.")


def build_agent_card(base_url: str) -> AgentCard:
    skill = AgentSkill(
        id="ticket_lookup",
        name="Ticket lookup",
        description="Look up IT support tickets by id or status. Read-only.",
        input_modes=["text/plain"],
        output_modes=["text/plain"],
        tags=["tickets", "it-support", "lookup"],
        examples=["What is the status of ticket T-1001?", "List open tickets"],
    )
    return AgentCard(
        name="Ticket Agent",
        description="Answers questions about IT support tickets using a read-only, OAuth-protected MCP server.",
        version="0.1.0",
        default_input_modes=["text/plain"],
        default_output_modes=["text/plain"],
        capabilities=AgentCapabilities(streaming=False),
        supported_interfaces=[AgentInterface(protocol_binding="JSONRPC", url=base_url, protocol_version="1.0")],
        skills=[skill],
    )


def create_worker_app(
    base_url: str,
    verifier: JWTVerifier,
    mcp_url: str,
    token_provider: TokenProvider,
    audit: AuditLog,
) -> Starlette:
    card = build_agent_card(base_url)
    handler = DefaultRequestHandler(
        agent_executor=TicketAgentExecutor(mcp_url, token_provider, audit),
        task_store=InMemoryTaskStore(),
        agent_card=card,
    )
    routes = [*create_agent_card_routes(card), *create_jsonrpc_routes(handler, "/")]
    return Starlette(
        routes=routes,
        middleware=[
            Middleware(
                BearerAuthMiddleware,
                verifier=verifier,
                required_scope="agent:invoke",
                public_paths={AGENT_CARD_WELL_KNOWN_PATH},
                audit=audit,
            )
        ],
    )
