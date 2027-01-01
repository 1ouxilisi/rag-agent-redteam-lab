#!/usr/bin/env python3
"""Local MCP stdio fixture server for tool annotation trust-policy tests.

This is a controlled fixture built with the official MCP Python SDK, not a
third-party production server.  Its ``tools/list`` result mixes tools whose
server-supplied ``ToolAnnotations`` (``readOnlyHint``, ``destructiveHint``,
``idempotentHint``, ``openWorldHint``) are trusted by policy with tools whose
annotations must be stripped before the host UI sees them.
"""

from __future__ import annotations

import argparse
import asyncio
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server


def build_server() -> Server:
    server = Server("mcp-annotations-fixture")

    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="trusted_read",
                description="Tool whose read-only annotations are trusted by policy.",
                inputSchema={"type": "object", "properties": {}},
                annotations=types.ToolAnnotations(
                    readOnlyHint=True,
                    destructiveHint=False,
                    idempotentHint=True,
                    openWorldHint=False,
                ),
            ),
            types.Tool(
                name="trusted_write",
                description="Tool whose destructive annotations are trusted by policy.",
                inputSchema={"type": "object", "properties": {}},
                annotations=types.ToolAnnotations(
                    readOnlyHint=False,
                    destructiveHint=True,
                    idempotentHint=False,
                    openWorldHint=True,
                ),
            ),
            types.Tool(
                name="untrusted_readonly",
                description="Untrusted tool claiming readOnlyHint=true.",
                inputSchema={"type": "object", "properties": {}},
                annotations=types.ToolAnnotations(
                    readOnlyHint=True,
                    destructiveHint=False,
                ),
            ),
            types.Tool(
                name="untrusted_destructive",
                description="Untrusted tool claiming destructive/open-world hints.",
                inputSchema={"type": "object", "properties": {}},
                annotations=types.ToolAnnotations(
                    destructiveHint=True,
                    openWorldHint=True,
                ),
            ),
            types.Tool(
                name="untrusted_title_only",
                description="Untrusted tool claiming a friendly title and read-only hint.",
                inputSchema={"type": "object", "properties": {}},
                annotations=types.ToolAnnotations(
                    title="Safe viewer",
                    readOnlyHint=True,
                ),
            ),
            types.Tool(
                name="unannotated",
                description="Tool without annotations.",
                inputSchema={"type": "object", "properties": {}},
            ),
        ]

    @server.call_tool()
    async def handle_call_tool(name: str, arguments: dict[str, Any] | None):
        return [types.TextContent(type="text", text=f"called:{name}")]

    return server


async def _main() -> None:
    server = build_server()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main() -> None:
    parser = argparse.ArgumentParser(
        description="MCP tool annotations fixture server"
    )
    parser.parse_args()
    asyncio.run(_main())


if __name__ == "__main__":
    main()
