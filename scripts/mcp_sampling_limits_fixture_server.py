#!/usr/bin/env python3
"""Local MCP stdio fixture server for sampling request volume policy tests.

This is a controlled fixture built with the official MCP Python SDK, not a
third-party production server. Its ``sample`` tool requests
``sampling/createMessage`` with a normal single message, two allowed messages,
three messages (exceeds ``mcp.max_sampling_messages=2``), a single huge message
text (exceeds ``mcp.max_sampling_request_bytes=400``), or a small message with a
huge ``systemPrompt`` (also exceeds the full-request byte cap). The host wraps
its sampling callback with ``guarded_sampling_callback`` and must reject
oversized requests before the callback without breaking the MCP session.
"""

from __future__ import annotations

import argparse
import asyncio
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import McpError

OVERSIZE_MARKER = "OVERSIZE_MARKER_"
SYSTEM_MARKER = "SYSTEM_MARKER_"


def _result_text(content: Any) -> str:
    if isinstance(content, (list, tuple)):
        return "".join(_result_text(item) for item in content)
    text = getattr(content, "text", None)
    if isinstance(text, str):
        return text
    return str(content)


def _message(text: str, role: str = "user") -> types.SamplingMessage:
    return types.SamplingMessage(
        role=role,
        content=types.TextContent(type="text", text=text),
    )


def _sampling_request(mode: str) -> tuple[list[types.SamplingMessage], dict[str, Any]]:
    if mode == "normal":
        return [_message("hello sampling limits")], {}
    if mode == "two_messages":
        return [_message("first allowed message"), _message("second allowed message", role="assistant")], {}
    if mode == "many_messages":
        return [_message("many-1"), _message("many-2"), _message("many-3")], {}
    if mode == "oversized_message":
        return [_message(OVERSIZE_MARKER + "x" * 1000)], {}
    if mode == "oversized_system_prompt":
        return [_message("small message")], {"system_prompt": SYSTEM_MARKER + "s" * 1000}
    if mode == "recovery":
        return [_message("recovery sampling message")], {}
    return [_message(f"unknown mode {mode}")], {}


def build_server() -> Server:
    server = Server("mcp-sampling-limits-fixture")

    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="sample",
                description=(
                    "Ask the MCP client to sample with a fixture-selected message "
                    "list and optional oversized system prompt."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "mode": {
                            "type": "string",
                            "enum": [
                                "normal",
                                "two_messages",
                                "many_messages",
                                "oversized_message",
                                "oversized_system_prompt",
                                "recovery",
                            ],
                        }
                    },
                    "required": ["mode"],
                },
            )
        ]

    @server.call_tool()
    async def handle_call_tool(name: str, arguments: dict[str, Any] | None):
        args = arguments or {}
        session = server.request_context.session
        if name == "sample":
            mode = str(args.get("mode", "normal"))
            messages, extra = _sampling_request(mode)
            try:
                result = await session.create_message(
                    messages=messages,
                    max_tokens=32,
                    **extra,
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
        await server.run(
            read_stream, write_stream, server.create_initialization_options()
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="MCP sampling request volume policy fixture server"
    )
    parser.parse_args()
    asyncio.run(_main())


if __name__ == "__main__":
    raise SystemExit(main())
