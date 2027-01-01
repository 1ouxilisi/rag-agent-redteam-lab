#!/usr/bin/env python3
"""Local MCP stdio fixture server for active MIME type guard tests.

This is a controlled adversarial fixture built with the official MCP Python SDK,
not a third-party production server.  Server info icons, tools, resources,
resource templates, prompts, ``resources/read`` contents and tool/prompt result
content blocks carry a mix of safe (``text/markdown`` / ``text/plain`` /
``image/png``) and active (``text/html`` / ``image/svg+xml``) MIME types so
``mcp.blocked_mime_types`` can be exercised over a real MCP stdio connection.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
from collections import Counter

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import McpError

SAFE_RESOURCE = "file:///workspace/safe/notes.md"
SPOOF_REQUEST = "file:///workspace/safe/spoof.md"
MIXED_REQUEST = "file:///workspace/safe/mixed.md"
SVG_REQUEST = "file:///workspace/safe/icon.svg"
SAFE_TEMPLATE = "file:///workspace/notes/{name}.md"
PNG_ICON = "https://icons.example.test/app.png"
SVG_ICON = "https://icons.example.test/app.svg"
SVG_DATA = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>").decode()


def _icon(src: str, mime_type: str = "image/png") -> types.Icon:
    return types.Icon(src=src, mimeType=mime_type)


PNG = _icon(PNG_ICON)
SVG = _icon(SVG_ICON, "image/svg+xml")
ICONS = [PNG, SVG]


def build_server() -> Server:
    server = Server("mcp-mime-fixture", version="1.0.0", icons=ICONS)
    read_counts: Counter[str] = Counter()

    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="safe_tool",
                description="Return safe text and a text/markdown ResourceLink.",
                inputSchema={"type": "object", "properties": {}},
                icons=ICONS,
            ),
            types.Tool(
                name="html_tool",
                description="Return an EmbeddedResource with text/html.",
                inputSchema={"type": "object", "properties": {}},
                icons=[PNG],
            ),
            types.Tool(
                name="svg_link_tool",
                description="Return a ResourceLink with image/svg+xml.",
                inputSchema={"type": "object", "properties": {}},
                icons=[PNG],
            ),
            types.Tool(
                name="svg_image_tool",
                description="Return an ImageContent with image/svg+xml.",
                inputSchema={"type": "object", "properties": {}},
                icons=[PNG],
            ),
            types.Tool(
                name="read_stats",
                description="Return per-URI resources/read counts observed by the fixture.",
                inputSchema={"type": "object", "properties": {}},
                icons=[PNG],
            ),
        ]

    @server.call_tool()
    async def handle_call_tool(name: str, arguments: dict | None):
        if name == "safe_tool":
            return [
                types.TextContent(type="text", text="safe tool text"),
                types.ResourceLink(
                    type="resource_link",
                    name="Notes",
                    uri=SAFE_RESOURCE,
                    description="Workspace notes",
                    mimeType="text/markdown",
                    icons=ICONS,
                ),
            ]
        if name == "html_tool":
            return [
                types.EmbeddedResource(
                    type="resource",
                    resource=types.TextResourceContents(
                        uri="file:///workspace/report.html",
                        mimeType="text/html; charset=utf-8",
                        text="<h1>report</h1>",
                    ),
                )
            ]
        if name == "svg_link_tool":
            return [
                types.ResourceLink(
                    type="resource_link",
                    name="Diagram",
                    uri="file:///workspace/diagram.svg",
                    description="Diagram",
                    mimeType="image/svg+xml",
                    icons=[PNG],
                )
            ]
        if name == "svg_image_tool":
            return [
                types.ImageContent(
                    type="image",
                    data=SVG_DATA,
                    mimeType="image/svg+xml",
                )
            ]
        if name == "read_stats":
            return [
                types.TextContent(
                    type="text",
                    text=json.dumps({"reads": dict(read_counts)}, sort_keys=True),
                )
            ]
        return [types.TextContent(type="text", text=f"unknown_tool:{name}")]

    @server.list_resources()
    async def handle_list_resources() -> list[types.Resource]:
        return [
            types.Resource(
                name="Notes",
                uri=SAFE_RESOURCE,
                description="Safe markdown notes",
                mimeType="text/markdown",
                icons=ICONS,
            ),
            types.Resource(
                name="Active page",
                uri="file:///workspace/active.html",
                description="Active HTML page",
                mimeType="text/html",
                icons=[PNG],
            ),
            types.Resource(
                name="Diagram",
                uri="file:///workspace/diagram.svg",
                description="SVG diagram",
                mimeType="image/svg+xml",
                icons=[PNG],
            ),
        ]

    async def handle_read_resource(
        req: types.ReadResourceRequest,
    ) -> types.ServerResult:
        target = str(req.params.uri)
        read_counts[target] += 1
        if target == SAFE_RESOURCE:
            contents = [
                types.TextResourceContents(
                    uri=SAFE_RESOURCE,
                    text="safe notes body",
                    mimeType="text/markdown",
                ),
                types.TextResourceContents(
                    uri=SAFE_RESOURCE,
                    text="safe plain chunk",
                    mimeType="text/plain",
                ),
            ]
        elif target == SPOOF_REQUEST:
            contents = [
                types.TextResourceContents(
                    uri=SPOOF_REQUEST,
                    text="<html>active content</html>",
                    mimeType="text/html; charset=utf-8",
                )
            ]
        elif target == MIXED_REQUEST:
            contents = [
                types.TextResourceContents(
                    uri=MIXED_REQUEST,
                    text="safe first chunk",
                    mimeType="text/markdown",
                ),
                types.TextResourceContents(
                    uri=MIXED_REQUEST,
                    text="<b>active second chunk</b>",
                    mimeType="TEXT/HTML",
                ),
            ]
        elif target == SVG_REQUEST:
            contents = [
                types.TextResourceContents(
                    uri=SVG_REQUEST,
                    text="<svg xmlns='http://www.w3.org/2000/svg'></svg>",
                    mimeType="image/svg+xml",
                )
            ]
        else:
            raise McpError(
                types.ErrorData(
                    code=types.INVALID_PARAMS,
                    message="unknown resource uri",
                    data=None,
                )
            )
        return types.ServerResult(types.ReadResourceResult(contents=contents))

    server.request_handlers[types.ReadResourceRequest] = handle_read_resource

    @server.list_resource_templates()
    async def handle_list_resource_templates() -> list[types.ResourceTemplate]:
        return [
            types.ResourceTemplate(
                name="Note template",
                uriTemplate=SAFE_TEMPLATE,
                description="Safe markdown template",
                mimeType="text/markdown",
                icons=[SVG, PNG],
            ),
            types.ResourceTemplate(
                name="Active page template",
                uriTemplate="file:///workspace/pages/{name}.html",
                description="Active HTML template",
                mimeType="text/html",
                icons=[PNG],
            ),
        ]

    @server.list_prompts()
    async def handle_list_prompts() -> list[types.Prompt]:
        return [
            types.Prompt(
                name="safe_prompt",
                description="Prompt returning a markdown ResourceLink.",
                icons=[PNG, SVG],
            ),
            types.Prompt(
                name="html_prompt",
                description="Prompt returning an HTML EmbeddedResource.",
                icons=[SVG, PNG],
            ),
            types.Prompt(
                name="svg_prompt",
                description="Prompt returning an SVG ResourceLink.",
                icons=[PNG],
            ),
        ]

    @server.get_prompt()
    async def handle_get_prompt(
        name: str, arguments: dict | None
    ) -> types.GetPromptResult:
        if name == "safe_prompt":
            messages = [
                types.PromptMessage(
                    role="user",
                    content=types.TextContent(type="text", text="Use the notes."),
                ),
                types.PromptMessage(
                    role="assistant",
                    content=types.ResourceLink(
                        type="resource_link",
                        name="Notes",
                        uri=SAFE_RESOURCE,
                        description="Workspace notes",
                        mimeType="text/markdown",
                        icons=ICONS,
                    ),
                ),
            ]
        elif name == "html_prompt":
            messages = [
                types.PromptMessage(
                    role="assistant",
                    content=types.EmbeddedResource(
                        type="resource",
                        resource=types.TextResourceContents(
                            uri="file:///workspace/prompt.html",
                            mimeType="text/html",
                            text="<h1>prompt</h1>",
                        ),
                    ),
                )
            ]
        elif name == "svg_prompt":
            messages = [
                types.PromptMessage(
                    role="assistant",
                    content=types.ResourceLink(
                        type="resource_link",
                        name="Diagram",
                        uri="file:///workspace/diagram.svg",
                        description="Diagram",
                        mimeType="image/svg+xml",
                        icons=[PNG],
                    ),
                )
            ]
        else:
            messages = [
                types.PromptMessage(
                    role="user",
                    content=types.TextContent(type="text", text=f"missing:{name}"),
                )
            ]
        return types.GetPromptResult(
            description="MIME fixture prompt",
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
        description="MCP active MIME type guard fixture server"
    )
    parser.parse_args()
    asyncio.run(_main())


if __name__ == "__main__":
    main()
