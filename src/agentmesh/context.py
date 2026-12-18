"""Request-scoped context shared by the middleware and the agent executors."""

from contextvars import ContextVar

trace_id_var: ContextVar[str] = ContextVar("trace_id", default="-")
caller_var: ContextVar[str] = ContextVar("caller", default="-")
