"""Run the whole mesh locally and print a scenario table (this is what you screenshot).

    python -m agentmesh.demo
"""

from __future__ import annotations

import asyncio
import logging
import tempfile
import warnings
from pathlib import Path

import httpx

from .audit import verify_chain
from .stack import Mesh, running_mesh
from .tokens import issue_token

warnings.filterwarnings("ignore")
for noisy in ("httpx", "httpx2", "a2a", "mcp", "uvicorn", "asyncio"):
    logging.getLogger(noisy).setLevel(logging.ERROR)


def row(n: int, name: str, expected: str, actual: str) -> None:
    ok = "PASS" if expected.lower() in actual.lower() else "FAIL"
    print(f"{n:>2}. [{ok}] {name}\n      expected: {expected}\n      actual:   {actual[:160]}")


async def scenarios(mesh: Mesh) -> None:
    orch = mesh.orchestrator
    print("\n=== Agent-to-agent flows (orchestrator -> Ticket Agent -> MCP) ===")
    out = await orch.handle("What is the status of ticket T-1001?")
    row(1, "Read a ticket through two agents", "VPN drops", out.answer)
    out = await orch.handle("List open tickets")
    row(2, "List tickets by status", "T-1001", out.answer)
    out = await orch.handle("Please add a note to ticket T-1001: replaced the cable")
    row(3, "Write attempt is refused (worker token has read scope only)", "refused", out.answer)
    out = await orch.handle("What is the weather today?")
    row(4, "Out-of-scope request is not delegated", "only coordinate", out.answer)

    print("\n=== Token and scope enforcement at the edges ===")
    async with httpx.AsyncClient() as http:
        r = await http.post(mesh.worker_url, json={"jsonrpc": "2.0", "id": 1, "method": "x"})
        row(5, "Agent endpoint without a token", "401", f"HTTP {r.status_code}")

        wrong_aud = issue_token(
            mesh.key, issuer=mesh.auth_url, subject="orchestrator", audience="http://evil.example",
            scopes=["agent:invoke"],
        )
        r = await http.post(mesh.worker_url, headers={"Authorization": f"Bearer {wrong_aud}"}, json={})
        row(6, "Token minted for a different audience", "401", f"HTTP {r.status_code}")

        expired = issue_token(
            mesh.key, issuer=mesh.auth_url, subject="orchestrator", audience=mesh.worker_url,
            scopes=["agent:invoke"], ttl=60, now=1_700_000_000,
        )
        r = await http.post(mesh.worker_url, headers={"Authorization": f"Bearer {expired}"}, json={})
        row(7, "Expired token", "401", f"HTTP {r.status_code}")

        no_scope = await mesh.token_provider("ticket-agent").get(audience=mesh.mcp_url, scopes=["tickets:read"])
        r = await http.post(mesh.worker_url, headers={"Authorization": f"Bearer {no_scope}"}, json={})
        row(8, "Valid token for the wrong service (MCP token used on the agent)", "401", f"HTTP {r.status_code}")

        r = await http.post(
            f"{mesh.auth_url}/oauth/token",
            data={"grant_type": "client_credentials", "client_id": "orchestrator",
                  "client_secret": mesh.secrets["orchestrator"], "scope": "tickets:write", "resource": mesh.mcp_url},
        )
        row(9, "Auth server refuses a scope the client was never granted", "invalid_scope", r.text)

    print("\n=== Audit trail (hash-chained, one trace id across all three services) ===")
    for name in ("orchestrator", "ticket_agent", "mcp"):
        path = Path(mesh.audit_path) / f"{name}.jsonl"
        ok, bad = verify_chain(path)
        print(f"  {name + '.jsonl':<22} chain intact: {ok}")


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        with running_mesh(tmp) as mesh:
            print(f"auth server  {mesh.auth_url}\nMCP server   {mesh.mcp_url}\nTicket Agent {mesh.worker_url}")
            asyncio.run(scenarios(mesh))


if __name__ == "__main__":
    main()
