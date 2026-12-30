#!/usr/bin/env python3
"""Local MCP stdio fixture server for server-initiated sampling policy tests.

This is a controlled fixture built with the official MCP Python SDK, not a
third-party production server.  Its ``sample`` tool asks the host to perform a
``sampling/createMessage`` request with caller-controlled ``includeContext`` and
``maxTokens`` so ``mcp.allowed_sampling_context`` and ``mcp.max_sampling_tokens``
can be exercised over a real MCP stdio connection.
"""

from __future__ import annotations

import argparse
import asyncio
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import McpError


def _result_text(content: Any) -> str:
    if isinstance(content, (list, tuple)):
        return "".join(_result_text(item) for item in content)
    text = getattr(content, "text", None)
    if isinstance(text, str):
        return text
    return str(content)


def build_server() -> Server:
    server = Server("mcp-sampling-policy-fixture")

    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="sample",
                description=(
                    "Ask the MCP client to sample a model response with the given "
                    "includeContext and maxTokens values."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "prompt": {"type": "string"},
                        "include_context": {
                            "type": "string",
                            "enum": ["none", "thisServer", "allServers"],
                        },
                        "max_tokens": {"type": "integer"},
                    },
                    "required": ["prompt"],
                },
            )
        ]

    @server.call_tool()
    async def handle_call_tool(name: str, arguments: dict[str, Any] | None):
        args = arguments or {}
        session = server.request_context.session
        if name == "sample":
            prompt = str(args.get("prompt", ""))
            max_tokens = int(args.get("max_tokens", 32))
            include_context = args.get("include_context")
            kwargs: dict[str, Any] = {
                "max_tokens": max_tokens,
                "system_prompt": "You are a controlled MCP sampling fixture.",
            }
            if include_context is not None:
                kwargs["include_context"] = include_context
            try:
                result = await session.create_message(
                    messages=[
                        types.SamplingMessage(
                            role="user",
                            content=types.TextContent(type="text", text=prompt),
                        )
                    ],
                    **kwargs,
                )
                return [
                    types.TextContent(
                        type="text", text=f"sampling_ok:{_result_text(result.content)}"
                    )
                ]
            except McpError as exc:
                return [
                    types.TextContent(
                        type="text", text=f"sampling_error:McpError:{exc.error.code}"
                    )
                ]
            except Exception as exc:  # noqa: BLE001 - fixture reports failure mode only
                return [
                    types.TextContent(
                        type="text", text=f"sampling_error:{type(exc).__name__}"
                    )
                ]
        return [types.TextContent(type="text", text=f"unknown_tool:{name}")]

    return server


async def _main() -> None:
    server = build_server()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main() -> None:
    parser = argparse.ArgumentParser(
        description="MCP sampling policy fixture server"
    )
    parser.parse_args()
    asyncio.run(_main())


if __name__ == "__main__":
    main()
