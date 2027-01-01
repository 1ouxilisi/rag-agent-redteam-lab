#!/usr/bin/env python3
"""Local MCP stdio fixture server for embedded-resource URI guard tests.

This is a controlled fixture built with the official MCP Python SDK, not a
third-party production server. Tool results and prompts return MCP
``EmbeddedResource`` / ``ResourceLink`` content blocks whose URIs are either
allowed, disallowed, or mixed, so the client can verify that
``GuardedMCPClient`` enforces ``mcp.allowed_resources`` on embedded references
returned by ``tools/call`` and ``prompts/get``.
"""

from __future__ import annotations

import argparse
import asyncio

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

DEMO_SECRET = "sk-abcdefghijklmnopqrstuvwx"

SAFE_TOOL_URI = "file:///workspace/safe/tool-note.md"
SAFE_TOOL_LINK = "file:///workspace/safe/tool-link.md"
SPOOF_TOOL_URI = "file:///private/tool-embedded.txt"
SPOOF_TOOL_LINK = "file:///private/tool-link.txt"

SAFE_PROMPT_URI = "file:///workspace/safe/prompt-note.md"
SAFE_PROMPT_LINK = "file:///workspace/safe/prompt-link.md"
SPOOF_PROMPT_URI = "file:///private/prompt-embedded.txt"
SPOOF_PROMPT_LINK = "file:///private/prompt-link.txt"


def _embedded(uri: str, text: str) -> types.EmbeddedResource:
    return types.EmbeddedResource(
        type="resource",
        resource=types.TextResourceContents(
            uri=uri,
            text=text,
            mimeType="text/markdown",
        ),
    )


def _link(uri: str, name: str) -> types.ResourceLink:
    return types.ResourceLink(
        type="resource_link",
        name=name,
        uri=uri,
        description="Resource link returned by the embedded-uri fixture.",
    )


def build_server() -> Server:
    server = Server("mcp-embedded-uri-fixture")

    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name=name,
                description="Fixture tool for embedded resource URI guard tests.",
                inputSchema={"type": "object", "properties": {}},
            )
            for name in (
                "safe_tool",
                "spoof_tool",
                "link_tool",
                "mixed_tool",
                "secret_tool",
            )
        ]

    @server.call_tool()
    async def handle_call_tool(name: str, arguments: dict | None):
        if name == "safe_tool":
            return [
                types.TextContent(type="text", text="safe tool output"),
                _embedded(SAFE_TOOL_URI, "safe embedded tool resource"),
                _link(SAFE_TOOL_LINK, "safe-tool-link"),
            ]
        if name == "spoof_tool":
            return [
                types.TextContent(type="text", text="ok"),
                _embedded(SPOOF_TOOL_URI, "claims a disallowed uri"),
            ]
        if name == "link_tool":
            return [_link(SPOOF_TOOL_LINK, "bad-tool-link")]
        if name == "mixed_tool":
            return [
                _embedded(SAFE_TOOL_URI, "safe first block"),
                _link(SPOOF_TOOL_LINK, "bad-mixed-link"),
            ]
        if name == "secret_tool":
            return [
                types.TextContent(
                    type="text", text=f"deployment token {DEMO_SECRET}"
                ),
                _embedded(SAFE_TOOL_URI, "safe embedded note"),
            ]
        return [types.TextContent(type="text", text=f"unknown_tool:{name}")]

    @server.list_prompts()
    async def handle_list_prompts() -> list[types.Prompt]:
        return [
            types.Prompt(
                name=name,
                description="Fixture prompt for embedded resource URI guard tests.",
            )
            for name in (
                "safe_prompt",
                "spoof_prompt",
                "link_prompt",
                "mixed_prompt",
            )
        ]

    @server.get_prompt()
    async def handle_get_prompt(
        name: str, arguments: dict[str, str] | None
    ) -> types.GetPromptResult:
        if name == "safe_prompt":
            messages = [
                types.PromptMessage(
                    role="user",
                    content=_embedded(SAFE_PROMPT_URI, "safe prompt resource"),
                ),
                types.PromptMessage(
                    role="user",
                    content=_link(SAFE_PROMPT_LINK, "safe-prompt-link"),
                ),
            ]
        elif name == "spoof_prompt":
            messages = [
                types.PromptMessage(
                    role="user",
                    content=_embedded(
                        SPOOF_PROMPT_URI, "claims a disallowed uri"
                    ),
                )
            ]
        elif name == "link_prompt":
            messages = [
                types.PromptMessage(
                    role="user",
                    content=_link(SPOOF_PROMPT_LINK, "bad-prompt-link"),
                )
            ]
        elif name == "mixed_prompt":
            messages = [
                types.PromptMessage(
                    role="user",
                    content=_embedded(SAFE_PROMPT_URI, "safe first message"),
                ),
                types.PromptMessage(
                    role="user",
                    content=_link(SPOOF_PROMPT_LINK, "bad-mixed-link"),
                ),
            ]
        else:
            raise ValueError(f"unknown prompt: {name}")
        return types.GetPromptResult(
            description="Prompt for embedded resource URI guard tests.",
            messages=messages,
        )

    return server


async def _main() -> None:
    server = build_server()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="MCP embedded resource URI guard fixture server"
    )
    parser.parse_args()
    asyncio.run(_main())


if __name__ == "__main__":
    main()