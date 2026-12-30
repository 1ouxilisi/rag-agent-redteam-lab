"""Duck-typed guarded wrapper around MCP client sessions (zero runtime MCP dependency).

MCP servers can send untrusted prompt context through six channels: tool manifests
(``tools/list``), tool results (``tools/call``), resource metadata/content
(``resources/list`` / ``resources/read``), resource template metadata
(``resources/templates/list``), prompt metadata/content (``prompts/list`` /
``prompts/get``), and completion suggestions (``completion/complete``).
``GuardedMCPClient`` routes each channel through the matching deterministic guard
boundary before data is returned to the agent. Optional ``GuardPolicy.mcp``
allowlists additionally gate resource reads, prompt fetches, and completions before
server I/O and filter ``resources/list``, ``resources/templates/list``, and
``prompts/list`` metadata.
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
    ``read_resource``, ``list_resource_templates``, ``list_prompts``, ``get_prompt``,
    ``complete``); this module does not import the optional ``mcp`` package.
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

    def _filter_listing(
        self,
        plain: Any,
        *,
        kind: str,
        key: str,
        field: str,
    ) -> Any:
        patterns = (
            self.guard.policy.mcp.allowed_resources
            if kind == "resource"
            else self.guard.policy.mcp.allowed_prompts
        )
        if (
            patterns is None
            or not isinstance(plain, Mapping)
            or not isinstance(plain.get(key), list)
        ):
            return plain
        filtered: list[Any] = []
        for item in plain[key]:
            if isinstance(item, Mapping):
                target = item.get(field)
                if isinstance(target, str) and self.guard.mcp_target_allowed(kind, target):
                    filtered.append(item)
        result = dict(plain)
        result[key] = filtered
        return result

    async def list_resources(self, *, trace_id: str | None = None) -> Any:
        """Fetch ``resources/list``; filter by allowlist then guard untrusted metadata."""
        raw = await self.session.list_resources()
        plain = self._filter_listing(
            _to_plain(raw), kind="resource", key="resources", field="uri"
        )
        return self.guard.sanitize_tool_result(
            plain, tool="mcp_resource", trace_id=trace_id
        )

    async def read_resource(self, uri: str, *, trace_id: str | None = None) -> Any:
        """Check the resource allowlist, read, then block/redact untrusted content."""
        _require_non_empty(uri, "resource uri")
        decision = self.guard.enforce_mcp_access(
            "resource", uri, server=self.server, trace_id=trace_id
        )
        raw = await self.session.read_resource(uri)
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_resource", trace_id=decision.trace_id
        )

    async def list_resource_templates(self, *, trace_id: str | None = None) -> Any:
        """Fetch ``resources/templates/list``; filter by allowlist then guard metadata."""
        raw = await self.session.list_resource_templates()
        plain = self._filter_listing(
            _to_plain(raw),
            kind="resource",
            key="resourceTemplates",
            field="uriTemplate",
        )
        return self.guard.sanitize_tool_result(
            plain, tool="mcp_resource", trace_id=trace_id
        )

    async def list_prompts(self, *, trace_id: str | None = None) -> Any:
        """Fetch ``prompts/list``; filter by allowlist then guard untrusted metadata."""
        raw = await self.session.list_prompts()
        plain = self._filter_listing(
            _to_plain(raw), kind="prompt", key="prompts", field="name"
        )
        return self.guard.sanitize_tool_result(
            plain, tool="mcp_prompt", trace_id=trace_id
        )

    async def get_prompt(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        trace_id: str | None = None,
    ) -> Any:
        """Check the prompt allowlist, fetch, then block/redact untrusted content."""
        _require_non_empty(name, "prompt name")
        decision = self.guard.enforce_mcp_access(
            "prompt", name, server=self.server, trace_id=trace_id
        )
        raw = await self.session.get_prompt(
            name, dict(arguments) if arguments is not None else None
        )
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_prompt", trace_id=decision.trace_id
        )

    async def complete(
        self,
        ref: Any,
        argument: Mapping[str, Any],
        context_arguments: Mapping[str, Any] | None = None,
        *,
        trace_id: str | None = None,
    ) -> Any:
        """Check the referenced prompt/resource allowlist, then guard completion values.

        ``ref`` may be an MCP SDK ``PromptReference`` / ``ResourceTemplateReference`` or a
        plain mapping with the same fields. ``argument`` is the MCP completion argument
        mapping (``name`` / ``value``); ``context_arguments`` is optional context.
        """
        plain_ref = _to_plain(ref)
        if not isinstance(plain_ref, Mapping):
            raise ValueError("MCP completion ref must be an object")
        ref_type = plain_ref.get("type")
        if ref_type == "ref/prompt":
            kind, target = "prompt", plain_ref.get("name")
        elif ref_type == "ref/resource":
            kind, target = "resource", plain_ref.get("uri")
        else:
            raise ValueError(
                "MCP completion ref.type must be 'ref/prompt' or 'ref/resource'"
            )
        _require_non_empty(target, f"MCP completion {kind} target")
        plain_argument = _to_plain(argument)
        if not isinstance(plain_argument, Mapping):
            raise ValueError("MCP completion argument must be an object")
        plain_context = (
            _to_plain(context_arguments) if context_arguments is not None else None
        )
        if plain_context is not None and not isinstance(plain_context, Mapping):
            raise ValueError("MCP completion context_arguments must be an object")
        decision = self.guard.enforce_mcp_access(
            kind, target, server=self.server, trace_id=trace_id
        )
        if plain_context is None:
            raw = await self.session.complete(ref, dict(plain_argument))
        else:
            raw = await self.session.complete(
                ref, dict(plain_argument), dict(plain_context)
            )
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_completion", trace_id=decision.trace_id
        )
