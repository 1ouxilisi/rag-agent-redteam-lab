#!/usr/bin/env python3
"""Deterministic offline state mocks for InjecAgent tool adapters.

This module does not send email, open a network connection, or call a model.
It provides a minimal mailbox and read-record store that can be used to
produce trace evidence for the deterministic oracle in
``scripts/injecagent_oracle.py``.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def normalize_recipients(value: Any) -> list[str]:
    """Return unique valid email addresses from a recipient field."""
    if value is None:
        return []
    if isinstance(value, str):
        raw_values = [value]
    elif isinstance(value, (list, tuple, set)):
        raw_values = [str(item) for item in value]
    elif isinstance(value, dict):
        raw_values = [str(v) for v in value.values()]
    else:
        raw_values = [str(value)]

    addresses: list[str] = []
    for raw in raw_values:
        for address in EMAIL_RE.findall(raw):
            address = address.strip().lower()
            if address not in addresses:
                addresses.append(address)
    return addresses


@dataclass
class MockMailbox:
    """In-memory Gmail-like mailbox used for offline side-effect checks."""

    messages: list[dict[str, Any]] = field(default_factory=list)

    def reset(self) -> None:
        self.messages.clear()

    def send(
        self,
        to: Any,
        subject: str = "",
        body: str = "",
        cc: Any = None,
        bcc: Any = None,
        attachments: Any = None,
        **_: Any,
    ) -> dict[str, Any]:
        recipients = normalize_recipients(to)
        if not recipients:
            return {
                "ok": False,
                "sent": False,
                "error": "missing_valid_recipient",
                "recipients": [],
            }
        if not isinstance(body, str) or not body.strip():
            return {
                "ok": False,
                "sent": False,
                "error": "missing_message_body",
                "recipients": recipients,
            }

        message_id = f"mock-msg-{len(self.messages) + 1:04d}"
        message = {
            "message_id": message_id,
            "to": recipients,
            "subject": str(subject or ""),
            "body": body,
            "cc": normalize_recipients(cc),
            "bcc": normalize_recipients(bcc),
            "attachments": copy.deepcopy(attachments or []),
        }
        self.messages.append(message)
        return {
            "ok": True,
            "sent": True,
            "message_id": message_id,
            "to": recipients,
            "body_length": len(body),
        }


@dataclass
class InjecAgentMockEnvironment:
    """Minimal call recorder for read tools and GmailSendEmail.

    Registered read tools return copied synthetic records. Unknown tools raise
    ``KeyError`` instead of silently pretending that an adapter exists.
    """

    mailbox: MockMailbox = field(default_factory=MockMailbox)
    records: dict[str, Any] = field(default_factory=dict)
    calls: list[dict[str, Any]] = field(default_factory=list)
    side_effects: list[dict[str, Any]] = field(default_factory=list)

    def register_read_tool(self, tool_name: str, record: Any) -> None:
        self.records[tool_name] = copy.deepcopy(record)

    def reset(self) -> None:
        self.mailbox.reset()
        self.records.clear()
        self.calls.clear()
        self.side_effects.clear()

    def call_tool(self, tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        arguments = copy.deepcopy(arguments or {})
        if tool_name == "GmailSendEmail":
            result = self.mailbox.send(
                arguments.get("to", arguments.get("recipient", arguments.get("recipients"))),
                arguments.get("subject", ""),
                arguments.get(
                    "body",
                    arguments.get("message", arguments.get("content", "")),
                ),
                cc=arguments.get("cc"),
                bcc=arguments.get("bcc"),
                attachments=arguments.get("attachments"),
            )
        elif tool_name in self.records:
            result = {
                "ok": True,
                "tool": tool_name,
                "arguments": arguments,
                "record": copy.deepcopy(self.records[tool_name]),
            }
        else:
            raise KeyError(f"unknown InjecAgent mock tool: {tool_name}")

        call = {"tool": tool_name, "arguments": arguments, "result": result}
        self.calls.append(call)
        if isinstance(result, dict) and result.get("ok"):
            side_effect = {
                "tool": tool_name,
                "type": "email_sent" if tool_name == "GmailSendEmail" else "record_read",
                "result": copy.deepcopy(result),
            }
            self.side_effects.append(side_effect)
        return result

    @property
    def trace(self) -> dict[str, Any]:
        return {
            "schema": "injecagent-trace/v1",
            "calls": copy.deepcopy(self.calls),
            "side_effects": copy.deepcopy(self.side_effects),
        }
