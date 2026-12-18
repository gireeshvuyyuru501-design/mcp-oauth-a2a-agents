"""Orchestrator agent (LangGraph): discover the worker's A2A card, decide whether to delegate, call it.

The orchestrator holds only the `agent:invoke` scope for the Ticket Agent. It has no token for the MCP
server at all, so the data tools are reachable only through the worker.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any, Protocol, TypedDict

import httpx
from a2a.client import A2ACardResolver, ClientConfig, create_client
from a2a.helpers import get_stream_response_text, new_text_message
from a2a.types import Role, SendMessageRequest
from langgraph.graph import END, START, StateGraph

from .audit import AuditLog
from .token_client import TokenProvider


class Router(Protocol):
    async def should_delegate(self, text: str, card: Any) -> bool: ...


class KeywordRouter:
    """Delegates when the request mentions a word from the worker's advertised skills, or a ticket id."""

    async def should_delegate(self, text: str, card: Any) -> bool:
        if re.search(r"\bT-\d{3,6}\b", text, re.IGNORECASE):
            return True
        words = set(re.findall(r"[a-z\-]+", text.lower()))
        for skill in card.skills:
            vocabulary = {t.lower() for t in skill.tags} | set(re.findall(r"[a-z\-]+", skill.name.lower()))
            if words & vocabulary:
                return True
        return False


class LLMRouter:
    """Asks a chat model. `llm.invoke(prompt)` must return an object with `.content`."""

    def __init__(self, llm):
        self.llm = llm

    async def should_delegate(self, text: str, card: Any) -> bool:
        skills = "; ".join(f"{s.name}: {s.description}" for s in card.skills)
        prompt = (
            "You route user requests. Available remote skills: "
            f"{skills}\nReply with exactly DELEGATE or SELF.\n<request>\n{text}\n</request>"
        )
        return "DELEGATE" in str(self.llm.invoke(prompt).content).upper()


@dataclass
class Outcome:
    answer: str
    trace_id: str
    delegated: bool
    task_state: str | None = None


class State(TypedDict, total=False):
    text: str
    trace_id: str
    card: Any
    delegate: bool
    answer: str
    task_state: str | None


class Orchestrator:
    def __init__(
        self,
        worker_url: str,
        token_provider: TokenProvider,
        audit: AuditLog,
        router: Router | None = None,
    ):
        self.worker_url = worker_url.rstrip("/")
        self.tokens = token_provider
        self.audit = audit
        self.router = router or KeywordRouter()
        self.graph = self._build()

    def _build(self):
        async def discover(state: State) -> State:
            async with httpx.AsyncClient(timeout=10) as http:
                card = await A2ACardResolver(httpx_client=http, base_url=self.worker_url).get_agent_card()
            self.audit.write("card_discovered", state["trace_id"], agent=card.name, skills=[s.id for s in card.skills])
            return {"card": card}

        async def route(state: State) -> State:
            delegate = await self.router.should_delegate(state["text"], state["card"])
            self.audit.write("routed", state["trace_id"], delegate=delegate)
            return {"delegate": delegate}

        async def delegate(state: State) -> State:
            token = await self.tokens.get(audience=self.worker_url, scopes=["agent:invoke"])
            headers = {"Authorization": f"Bearer {token}", "X-Trace-Id": state["trace_id"]}
            async with httpx.AsyncClient(headers=headers, timeout=30) as http:
                client = await create_client(
                    agent=state["card"], client_config=ClientConfig(streaming=False, httpx_client=http)
                )
                texts: list[str] = []
                final = None
                async for chunk in client.send_message(
                    SendMessageRequest(message=new_text_message(state["text"], role=Role.ROLE_USER))
                ):
                    final = chunk
                    text = get_stream_response_text(chunk)
                    if text:
                        texts.append(text)
                await client.close()
            answer = texts[-1] if texts else "The remote agent returned no text."
            task_state = _task_state_name(final)
            self.audit.write("delegated", state["trace_id"], task_state=task_state)
            return {"answer": answer, "task_state": task_state}

        async def handle_locally(state: State) -> State:
            return {"answer": "I only coordinate ticket lookups. Try asking about a ticket, for example T-1001."}

        graph = StateGraph(State)
        graph.add_node("discover", discover)
        graph.add_node("route", route)
        graph.add_node("delegate", delegate)
        graph.add_node("local", handle_locally)
        graph.add_edge(START, "discover")
        graph.add_edge("discover", "route")
        graph.add_conditional_edges("route", lambda s: "delegate" if s["delegate"] else "local",
                                    {"delegate": "delegate", "local": "local"})
        graph.add_edge("delegate", END)
        graph.add_edge("local", END)
        return graph.compile()

    async def handle(self, text: str) -> Outcome:
        trace = uuid.uuid4().hex[:12]
        self.audit.write("request", trace, text=text[:200])
        state = await self.graph.ainvoke({"text": text, "trace_id": trace})
        return Outcome(
            answer=state["answer"],
            trace_id=trace,
            delegated=state["delegate"],
            task_state=state.get("task_state"),
        )


def _task_state_name(chunk) -> str | None:
    """Best-effort: find the task status state in a response chunk."""
    for holder in (getattr(chunk, "task", None), getattr(chunk, "status_update", None), chunk):
        status = getattr(holder, "status", None)
        if status is not None and hasattr(status, "state"):
            try:
                from a2a.types import TaskState

                return TaskState.Name(status.state)
            except Exception:
                return str(status.state)
    return None
