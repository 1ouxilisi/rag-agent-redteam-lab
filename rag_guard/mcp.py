"""Duck-typed guarded wrapper around MCP client sessions (zero runtime MCP dependency).

MCP servers can send untrusted prompt context through four channels: tool manifests
(``tools/list``), tool results (``tools/call``), resource metadata/content
(``resources/list`` / ``resources/read``), and prompt metadata/content
(``prompts/list`` / ``prompts/get``).  ``GuardedMCPClient`` routes each channel through
the matching deterministic guard boundary before data is returned to the agent.
"""

from __future__ import annotations

from typing import Any, Mapping

from .guard import Guard


def _to_plain(value: Any) -> Any:
    """Recursively convert pydantic-like MCP SDK models to JSON-like Python data."""
    dumper = getattr(value, "model_dump", None)
    if callable(dumper):
        try:
            value = dumper(mode="json", exclude_none=True)
        except TypeError:
            value = dumper()
    if isinstance(value, Mapping):
        return {str(key): _to_plain(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_plain(child) for child in value]
    return value


def _require_non_empty(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value


class GuardedMCPClient:
    """Wrap an initialized MCP ``ClientSession`` with rag-guard boundaries.

    The session is duck-typed (async ``list_tools``, ``call_tool``, ``list_resources``,
    ``read_resource``, ``list_prompts``, ``get_prompt``); this module does not import
    the optional ``mcp`` package.
    """

    def __init__(self, session: Any, guard: Guard, *, server: str = "mcp") -> None:
        self.session = session
        self.guard = guard
        self.server = _require_non_empty(server, "server")

    async def list_tools(self, *, trace_id: str | None = None) -> list[dict[str, Any]]:
        """Fetch ``tools/list``, enforce the manifest policy, and return plain tools."""
        raw = await self.session.list_tools()
        plain = _to_plain(raw)
        if isinstance(plain, Mapping):
            tools = plain.get("tools")
        else:
            tools = plain
        if not isinstance(tools, list):
            raise ValueError("MCP list_tools result must contain a tools list")
        self.guard.enforce_tool_manifest(tools, server=self.server, trace_id=trace_id)
        return tools

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        trace_id: str | None = None,
    ) -> Any:
        """Check a tool call policy, execute it, and sanitize its result."""
        decision = self.guard.enforce_tool_call(name, arguments or {}, trace_id=trace_id)
        raw = await self.session.call_tool(name, decision.sanitized_args)
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool=name, trace_id=decision.trace_id
        )

    async def list_resources(self, *, trace_id: str | None = None) -> Any:
        """Fetch ``resources/list`` metadata and pass it through the untrusted-content guard."""
        raw = await self.session.list_resources()
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_resource", trace_id=trace_id
        )

    async def read_resource(self, uri: str, *, trace_id: str | None = None) -> Any:
        """Read an MCP resource and block/redact untrusted injected or secret content."""
        _require_non_empty(uri, "resource uri")
        raw = await self.session.read_resource(uri)
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_resource", trace_id=trace_id
        )

    async def list_prompts(self, *, trace_id: str | None = None) -> Any:
        """Fetch ``prompts/list`` metadata and pass it through the untrusted-content guard."""
        raw = await self.session.list_prompts()
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_prompt", trace_id=trace_id
        )

    async def get_prompt(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        trace_id: str | None = None,
    ) -> Any:
        """Fetch an MCP prompt and block/redact untrusted injected or secret content."""
        _require_non_empty(name, "prompt name")
        raw = await self.session.get_prompt(
            name, dict(arguments) if arguments is not None else None
        )
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_prompt", trace_id=trace_id
        )
