# agentmesh: OAuth-protected MCP server and A2A agents

Three small services that show how to let AI agents call each other and call tools **without shared passwords or all-powerful keys**:

```
 user text
    |
 Orchestrator (LangGraph)          holds ONE scope: agent:invoke  (audience = Ticket Agent)
    |  A2A over HTTP, Bearer JWT, X-Trace-Id
 Ticket Agent (A2A server)         holds ONE scope: tickets:read  (audience = MCP server)
    |  MCP over HTTP, Bearer JWT, X-Trace-Id
 Ticket MCP server (FastMCP-style) tools: list_tickets, get_ticket (read) / add_ticket_note (write)

 Auth server (OAuth 2.0 client_credentials, RS256, JWKS)  <- all three services verify tokens against it
```

The point of the design: the orchestrator has **no token for the MCP server at all**, and the Ticket Agent's token is **read-only**. Asking the system to write a note is refused by the MCP server, and the refusal is recorded in a tamper-evident audit log.

## What is implemented

| Piece | File | Notes |
| --- | --- | --- |
| OAuth 2.0 token endpoint | `auth_server.py` | `client_credentials` only. Scope and audience (RFC 8707 `resource`) are checked against what each client was granted. Secrets are stored as SHA-256 digests and compared in constant time. |
| JWT issue and verify | `tokens.py` | RS256 only (the `alg` header is never trusted), required claims `exp iat iss sub aud`, JWKS cache with a rate-limited refresh when an unknown `kid` appears. |
| MCP server | `mcp_server.py` | Official `mcp` SDK (`MCPServer` with a token verifier). Per-tool scope checks. Every allow and deny is audited. |
| A2A agent | `worker_agent.py` | Official `a2a-sdk`. Public agent card, everything else behind a bearer-token middleware (`http_auth.py`). |
| Orchestrator | `orchestrator.py` | LangGraph: discover card, route, delegate. Keyword router by default, LLM router optional (tested with a fake model). |
| Audit | `audit.py` | Hash-chained JSONL. Editing or deleting a line breaks `verify_chain`. One trace id follows a request across all three services. |
| Local stack | `stack.py` | Starts all three servers on random ports. Used by both the demo and the integration tests. |

## Run it

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -v          # 40 tests
python -m agentmesh.demo     # nine scenarios, prints PASS/FAIL for each
```

No cloud account, API key or LLM is needed. The demo uses throwaway secrets and a fresh signing key on every run.

## What the demo and tests prove

- A ticket read goes orchestrator -> Ticket Agent -> MCP and comes back.
- A write attempt is refused by the MCP server (`Missing required scope: tickets:write`) and the ticket is unchanged.
- No token, a token for another audience, an expired token, a token signed with a different key, `alg: none`, an HS256 token forged with the public key, and a token meant for a different service are all rejected.
- The auth server will not mint a scope a client was never granted.
- The same trace id appears in all three audit logs, and all three hash chains verify.

## Known limits (be honest about these in interviews)

- Tickets live in memory and reset on restart. This is a demo of the auth and delegation pattern, not a ticketing system.
- Only the `client_credentials` grant is implemented. There is no user login, consent screen, refresh token or token revocation.
- The auth server is a minimal teaching implementation, not a replacement for Keycloak, Entra ID, Auth0 or Okta. In production you would use one of those as the issuer and keep this verification code.
- Single process per service, no TLS (localhost HTTP), no rate limiting.
- The Ticket Agent understands a small set of phrasings by pattern matching. It is not LLM-driven.

## Status checklist (update after running on your machine)

- [x] Unit and integration tests passed in the build environment (40 passed)
- [x] Tests passed on my machine (40 passed)
- [x] Demo run on my machine (9 PASS, 0 FAIL, 3 chains intact)
- [ ] Demo evidence saved as real screenshots in `docs/screenshots/`
- [ ] CI green on GitHub

The PNG evidence currently in `docs/screenshots/` was rendered from run logs; it is not presented as a real screenshot.

## Layout

```
src/agentmesh/   auth_server tokens token_client mcp_server worker_agent orchestrator http_auth stack demo audit context
tests/           test_tokens test_auth_server test_mesh
docs/            SCREENSHOTS.md, screenshots/
.github/workflows/ci.yml
```

License: MIT
