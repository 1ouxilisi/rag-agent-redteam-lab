#!/usr/bin/env python3
"""Local MCP stdio fixture server for server-supplied sampling toolChoice tests.

This is a controlled fixture built with the official MCP Python SDK, not a
third-party production server. Its ``sample`` tool asks the host to perform a
``sampling/createMessage`` request carrying an allowlisted sampling tool plus a
``toolChoice`` selected by the ``mode`` argument, so
``mcp.allowed_sampling_tool_choices`` can be exercised over real MCP stdio.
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


def _sampling_tool() -> types.Tool:
    return types.Tool(
        name="allowed_tool",
        description="allowlisted sampling tool for toolChoice policy tests",
        inputSchema={"type": "object", "properties": {}},
    )


def _choice_mode(mode: str) -> str | None:
    return {
        "none": "none",
        "auto": "auto",
        "required": "required",
    }.get(mode)


def build_server() -> Server:
    server = Server("mcp-sampling-tool-choice-fixture")

    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="sample",
                description=(
                    "Ask the MCP client to sample with an allowlisted tool and the "
                    "selected server-supplied toolChoice mode."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "prompt": {"type": "string"},
                        "mode": {
                            "type": "string",
                            "enum": [
                                "default",
                                "none",
                                "auto",
                                "required",
                            ],
                        },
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
            mode = str(args.get("mode", "default"))
            kwargs: dict[str, Any] = {
                "max_tokens": 32,
                "system_prompt": "You are a controlled MCP sampling toolChoice fixture.",
                "tools": [_sampling_tool()],
            }
            choice_mode = _choice_mode(mode)
            if choice_mode is not None:
                kwargs["tool_choice"] = types.ToolChoice(mode=choice_mode)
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
        await server.run(
            read_stream, write_stream, server.create_initialization_options()
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="MCP sampling toolChoice policy fixture server"
    )
    parser.parse_args()
    asyncio.run(_main())


if __name__ == "__main__":
    main()
