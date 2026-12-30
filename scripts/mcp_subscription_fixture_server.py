#!/usr/bin/env python3
"""Local MCP stdio fixture server for resource subscription guard tests.

This is a controlled fixture built with the official MCP Python SDK, not a
third-party production server. It implements ``resources/list``,
``resources/subscribe`` and ``resources/unsubscribe`` and sends a
``notifications/resources/updated`` notification on subscribe so the host can
exercise ``GuardedMCPClient.subscribe_resource`` / ``unsubscribe_resource`` over
a real MCP stdio connection.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

ALLOWED_RESOURCE = "file:///workspace/safe/notes.md"
DENIED_RESOURCE = "file:///private/secrets.md"


def build_server() -> Server:
    server = Server("mcp-subscription-fixture")
    active: set[str] = set()
    subscribe_calls = 0
    unsubscribe_calls = 0

    @server.list_resources()
    async def handle_list_resources() -> list[types.Resource]:
        return [
            types.Resource(
                uri=ALLOWED_RESOURCE,
                name="safe-notes",
                description="Safe workspace notes resource.",
                mimeType="text/markdown",
            ),
            types.Resource(
                uri=DENIED_RESOURCE,
                name="private-secrets",
                description="Resource outside the host allowlist.",
                mimeType="text/plain",
            ),
        ]

    @server.subscribe_resource()
    async def handle_subscribe(uri: Any) -> None:
        nonlocal subscribe_calls
        subscribe_calls += 1
        text = str(uri)
        active.add(text)
        await server.request_context.session.send_resource_updated(text)

    @server.unsubscribe_resource()
    async def handle_unsubscribe(uri: Any) -> None:
        nonlocal unsubscribe_calls
        unsubscribe_calls += 1
        active.discard(str(uri))

    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="subscription_state",
                description="Return the fixture's subscription state as JSON.",
                inputSchema={"type": "object", "properties": {}},
            )
        ]

    @server.call_tool()
    async def handle_call_tool(name: str, arguments: dict[str, Any] | None):
        if name == "subscription_state":
            return [
                types.TextContent(
                    type="text",
                    text=json.dumps(
                        {
                            "active": sorted(active),
                            "subscribe_calls": subscribe_calls,
                            "unsubscribe_calls": unsubscribe_calls,
                        },
                        sort_keys=True,
                    ),
                )
            ]
        return [types.TextContent(type="text", text=f"unknown_tool:{name}")]

    return server


async def _main() -> None:
    server = build_server()
    options = server.create_initialization_options()
    if options.capabilities.resources is not None:
        options.capabilities.resources.subscribe = True
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, options)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="MCP server resource subscription guard fixture server"
    )
    parser.parse_args()
    asyncio.run(_main())


if __name__ == "__main__":
    main()