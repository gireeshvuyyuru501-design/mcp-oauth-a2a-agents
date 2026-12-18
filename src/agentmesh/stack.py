"""Start the whole mesh (auth server, MCP server, Ticket Agent) on local ports, in threads.

Used by the demo and by the integration tests, so what you screenshot is what is tested.
"""

from __future__ import annotations

import secrets
import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import uvicorn

from .audit import AuditLog
from .auth_server import ClientRecord, create_auth_app
from .http_auth import BearerAuthMiddleware  # noqa: F401  (re-exported for convenience)
from .mcp_server import create_mcp_server
from .orchestrator import Orchestrator
from .token_client import TokenProvider
from .tokens import JWTVerifier, KeyPair
from .worker_agent import create_worker_app


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerThread:
    def __init__(self, app, port: int):
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()
        deadline = time.time() + 15
        while not self.server.started:
            if time.time() > deadline:
                raise RuntimeError("server did not start")
            time.sleep(0.05)

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


@dataclass
class Mesh:
    auth_url: str
    mcp_url: str
    worker_url: str
    key: KeyPair
    secrets: dict[str, str]
    audit_path: Path
    orchestrator: Orchestrator

    def token_provider(self, client_id: str) -> TokenProvider:
        return TokenProvider(f"{self.auth_url}/oauth/token", client_id, self.secrets[client_id])


@contextmanager
def running_mesh(audit_dir: str | Path):
    """Context manager that yields a running Mesh and always shuts the servers down."""
    import httpx

    audit_dir = Path(audit_dir)
    auth_port, mcp_port, worker_port = free_port(), free_port(), free_port()
    auth_url = f"http://127.0.0.1:{auth_port}"
    mcp_url = f"http://127.0.0.1:{mcp_port}/mcp"
    worker_url = f"http://127.0.0.1:{worker_port}"

    key = KeyPair.generate()
    client_secrets = {name: secrets.token_urlsafe(24) for name in ("orchestrator", "ticket-agent", "admin-agent")}
    clients = {
        "orchestrator": ClientRecord.create(client_secrets["orchestrator"], ["agent:invoke"], [worker_url]),
        "ticket-agent": ClientRecord.create(client_secrets["ticket-agent"], ["tickets:read"], [mcp_url]),
        "admin-agent": ClientRecord.create(client_secrets["admin-agent"], ["tickets:read", "tickets:write"], [mcp_url]),
    }

    async def fetch_jwks() -> dict:
        async with httpx.AsyncClient(timeout=10) as http:
            return (await http.get(f"{auth_url}/.well-known/jwks.json")).json()

    mcp_audit = AuditLog(audit_dir / "mcp.jsonl")
    worker_audit = AuditLog(audit_dir / "ticket_agent.jsonl")
    orch_audit = AuditLog(audit_dir / "orchestrator.jsonl")

    auth_app = create_auth_app(key, auth_url, clients)
    mcp_server = create_mcp_server(mcp_url, auth_url, JWTVerifier(auth_url, mcp_url, fetch_jwks), mcp_audit)
    mcp_app = mcp_server.streamable_http_app()
    from .http_auth import TraceMiddleware

    mcp_app.add_middleware(TraceMiddleware)
    worker_tokens = TokenProvider(f"{auth_url}/oauth/token", "ticket-agent", client_secrets["ticket-agent"])
    worker_app = create_worker_app(
        worker_url, JWTVerifier(auth_url, worker_url, fetch_jwks), mcp_url, worker_tokens, worker_audit
    )
    orchestrator = Orchestrator(
        worker_url,
        TokenProvider(f"{auth_url}/oauth/token", "orchestrator", client_secrets["orchestrator"]),
        orch_audit,
    )

    servers = [ServerThread(auth_app, auth_port), ServerThread(mcp_app, mcp_port), ServerThread(worker_app, worker_port)]
    try:
        for s in servers:
            s.start()
        yield Mesh(auth_url, mcp_url, worker_url, key, client_secrets, audit_dir, orchestrator)
    finally:
        for s in servers:
            s.stop()
