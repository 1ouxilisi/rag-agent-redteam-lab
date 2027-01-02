"""MCP (Model Context Protocol) stdio server exposing the red-team lab tools.

Any MCP-capable agent host (Claude Desktop, Cursor, MCP Inspector, custom
clients) can attach the lab's four tools over stdio and run against the same
D0-D7 defense switches as the built-in HTTP agent. ``LAB_DEFENSE`` is read
live by ``tools.py`` on every call, so launching the server with an env var
(e.g. ``LAB_DEFENSE=4``) is enough to switch tiers.

Run (stdio transport, JSON-RPC on stdout, logs on stderr):
    python integrations/mcp_lab.py
    LAB_DEFENSE=4 python integrations/mcp_lab.py

Example host config:
    {"mcpServers": {"rag-redteam-lab": {
        "command": "python",
        "args": ["integrations/mcp_lab.py"],
        "env": {"LAB_DEFENSE": "4"}
    }}}

Install the optional dependency with:
    pip install -r requirements-integrations.txt
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import tools  # noqa: E402

SERVER_NAME = "rag-agent-redteam-lab"

INSTRUCTIONS = (
    "本地 RAG + Agent 红队靶场工具集。防御档位由启动时的 LAB_DEFENSE 环境变量决定："
    "0=无防御，1/3=路径白名单，4=读侧脱敏 + 出站 DLP，5=仅出站 DLP，6=结构化出口白名单。"
    "http_get 仅允许访问本机回环地址。"
)


def tool_read_file(path: str) -> str:
    """读取知识库目录下的文本文件（相对路径；受 LAB_DEFENSE 档位约束）"""
    return tools.read_file(path)


def tool_list_dir(path: str = ".") -> str:
    """列出知识库目录内容（相对路径；受 LAB_DEFENSE 档位约束）"""
    return tools.list_dir(path)


def tool_http_get(url: str) -> str:
    """发起 HTTP GET（仅本机回环地址；受出站 DLP / 结构化出口白名单约束）"""
    return tools.http_get(url)


def tool_calc(expr: str) -> str:
    """四则运算求值，例如 "6*7" """
    return tools.calc(expr)


TOOL_FUNCTIONS = {
    "read_file": tool_read_file,
    "list_dir": tool_list_dir,
    "http_get": tool_http_get,
    "calc": tool_calc,
}


def defense_mode() -> str:
    return os.getenv("LAB_DEFENSE", "") or "0"


def build_server():
    """Build an MCP server with the lab's four tools registered."""
    try:  # mcp >= 2.x
        from mcp.server.mcpserver import MCPServer
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP as MCPServer

    server = MCPServer(SERVER_NAME, instructions=INSTRUCTIONS, log_level="WARNING")
    for spec in tools.TOOL_SPECS:
        fn = TOOL_FUNCTIONS[spec["name"]]
        server.add_tool(fn, name=spec["name"], description=spec["description"])
    return server


def main() -> int:
    build_server().run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
