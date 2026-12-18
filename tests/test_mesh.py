"""Integration tests: real HTTP servers on localhost (auth server, MCP server, A2A Ticket Agent)."""

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import httpx

from agentmesh.audit import verify_chain
from agentmesh.orchestrator import KeywordRouter, LLMRouter
from agentmesh.tokens import issue_token
from agentmesh.worker_agent import McpToolError, call_mcp_tool

import pytest


def run(coro):
    return asyncio.run(coro)


async def mcp_token(mesh, client_id, scopes):
    return await mesh.token_provider(client_id).get(audience=mesh.mcp_url, scopes=scopes)


def audit_events(mesh, name):
    path = Path(mesh.audit_path) / f"{name}.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


# ---- agent to agent ---------------------------------------------------------

def test_read_flows_through_orchestrator_worker_and_mcp(mesh):
    out = run(mesh.orchestrator.handle("What is the status of ticket T-1001?"))
    assert out.delegated and out.task_state == "TASK_STATE_COMPLETED"
    assert "VPN drops every hour" in out.answer and "open" in out.answer


def test_list_filter_by_status(mesh):
    out = run(mesh.orchestrator.handle("List closed tickets"))
    assert "T-1003" in out.answer and "T-1001" not in out.answer


def test_write_is_refused_and_ticket_is_unchanged(mesh):
    out = run(mesh.orchestrator.handle("Please add a note to ticket T-1002: replaced the battery"))
    assert out.task_state == "TASK_STATE_FAILED" and "Missing required scope: tickets:write" in out.answer

    async def notes():
        token = await mcp_token(mesh, "admin-agent", ["tickets:read"])
        return (await call_mcp_tool(mesh.mcp_url, token, "get_ticket", {"ticket_id": "T-1002"}, "t"))["notes"]

    assert run(notes()) == []


def test_unrelated_request_is_not_delegated(mesh):
    out = run(mesh.orchestrator.handle("Write me a poem about the sea"))
    assert not out.delegated and "only coordinate" in out.answer


def test_unknown_ticket_reports_error(mesh):
    out = run(mesh.orchestrator.handle("status of ticket T-9999"))
    assert out.task_state == "TASK_STATE_FAILED" and "not found" in out.answer


# ---- MCP server, called directly -------------------------------------------

def test_mcp_without_token_is_401_with_challenge(mesh):
    r = httpx.post(mesh.mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                   headers={"Accept": "application/json, text/event-stream"})
    assert r.status_code == 401 and "Bearer" in r.headers["www-authenticate"]


def test_mcp_token_for_another_audience_is_401(mesh):
    token = issue_token(mesh.key, issuer=mesh.auth_url, subject="x", audience="http://other",
                        scopes=["tickets:read"])
    r = httpx.post(mesh.mcp_url, headers={"Authorization": f"Bearer {token}",
                                          "Accept": "application/json, text/event-stream"}, json={})
    assert r.status_code == 401


def test_read_token_cannot_call_write_tool(mesh):
    async def attempt():
        token = await mcp_token(mesh, "ticket-agent", ["tickets:read"])
        with pytest.raises(McpToolError, match="Missing required scope"):
            await call_mcp_tool(mesh.mcp_url, token, "add_ticket_note", {"ticket_id": "T-1001", "note": "x"}, "t")

    run(attempt())


def test_write_token_can_call_write_tool(mesh):
    async def attempt():
        token = await mcp_token(mesh, "admin-agent", ["tickets:read", "tickets:write"])
        out = await call_mcp_tool(mesh.mcp_url, token, "add_ticket_note", {"ticket_id": "T-1003", "note": "done"}, "t")
        assert out["notes"] == 1

    run(attempt())


def test_auth_server_will_not_mint_write_scope_for_the_worker_identity(mesh):
    r = httpx.post(f"{mesh.auth_url}/oauth/token", data={
        "grant_type": "client_credentials", "client_id": "ticket-agent",
        "client_secret": mesh.secrets["ticket-agent"], "scope": "tickets:write", "resource": mesh.mcp_url})
    assert r.status_code == 400 and r.json()["error"] == "invalid_scope"


# ---- A2A agent endpoint -----------------------------------------------------

def test_agent_card_is_public(mesh):
    card = httpx.get(f"{mesh.worker_url}/.well-known/agent-card.json").json()
    assert card["name"] == "Ticket Agent" and card["skills"][0]["id"] == "ticket_lookup"


def test_agent_endpoint_rejects_missing_wrong_audience_and_missing_scope(mesh):
    assert httpx.post(mesh.worker_url, json={}).status_code == 401
    wrong_aud = issue_token(mesh.key, issuer=mesh.auth_url, subject="x", audience="http://other",
                            scopes=["agent:invoke"])
    assert httpx.post(mesh.worker_url, json={}, headers={"Authorization": f"Bearer {wrong_aud}"}).status_code == 401
    no_scope = issue_token(mesh.key, issuer=mesh.auth_url, subject="x", audience=mesh.worker_url,
                           scopes=["something:else"])
    assert httpx.post(mesh.worker_url, json={}, headers={"Authorization": f"Bearer {no_scope}"}).status_code == 403


# ---- audit and correlation --------------------------------------------------

def test_one_trace_id_appears_in_all_three_audit_logs(mesh):
    out = run(mesh.orchestrator.handle("status of ticket T-1001"))
    for name in ("orchestrator", "ticket_agent", "mcp"):
        assert any(e["request_id"] == out.trace_id for e in audit_events(mesh, name)), name


def test_denied_write_is_recorded_in_mcp_audit(mesh):
    out = run(mesh.orchestrator.handle("add a note to ticket T-1001: test"))
    denied = [e for e in audit_events(mesh, "mcp") if e["event"] == "tool_denied" and e["request_id"] == out.trace_id]
    assert denied and denied[0]["required_scope"] == "tickets:write" and denied[0]["client"] == "ticket-agent"


def test_audit_chains_are_intact(mesh):
    for name in ("orchestrator", "ticket_agent", "mcp"):
        assert verify_chain(Path(mesh.audit_path) / f"{name}.jsonl")[0], name


# ---- routers ----------------------------------------------------------------

CARD = SimpleNamespace(
    skills=[SimpleNamespace(name="Ticket lookup", description="Look up IT tickets.", tags=["tickets", "it-support"])]
)


def test_keyword_router():
    router = KeywordRouter()
    assert run(router.should_delegate("what's up with T-1001", CARD))
    assert run(router.should_delegate("any tickets about vpn?", CARD))
    assert not run(router.should_delegate("tell me a joke", CARD))


def test_llm_router_uses_model_decision():
    class FakeLLM:
        def __init__(self, reply):
            self.reply, self.prompt = reply, None

        def invoke(self, prompt):
            self.prompt = prompt
            return SimpleNamespace(content=self.reply)

    delegate, local = FakeLLM("DELEGATE"), FakeLLM("SELF")
    assert run(LLMRouter(delegate).should_delegate("x", CARD)) is True
    assert run(LLMRouter(local).should_delegate("x", CARD)) is False
    assert "<request>" in delegate.prompt  # user text is delimited as data
