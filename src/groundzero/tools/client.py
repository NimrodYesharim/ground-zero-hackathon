"""The agents' side of gz-tools. Every agent read goes through here."""
from __future__ import annotations

import asyncio
import json
import os
from typing import Any

from mcp import Client

from groundzero import config


class ToolError(RuntimeError):
    pass


def _parse(result: Any) -> Any:
    if getattr(result, "isError", False) or getattr(result, "is_error", False):
        texts = [getattr(c, "text", "") for c in (result.content or [])]
        raise ToolError("; ".join(t for t in texts if t) or "tool error")
    structured = getattr(result, "structuredContent", None) or getattr(result, "structured_content", None)
    if structured is not None:
        if isinstance(structured, dict) and set(structured) == {"result"}:
            return structured["result"]
        return structured
    texts = [getattr(c, "text", None) for c in (result.content or [])]
    texts = [t for t in texts if t is not None]
    if not texts:
        return None
    parsed = []
    for t in texts:
        try:
            parsed.append(json.loads(t))
        except json.JSONDecodeError:
            parsed.append(t)
    return parsed[0] if len(parsed) == 1 else parsed


def _target():
    """The tool server: over HTTP, or in-process for tests on the test database (same tools, same role)."""
    if os.environ.get("GZ_TOOLS_INPROCESS") == "1":
        from groundzero.tools.mcp_server import server
        return server
    return config.TOOLS_URL


async def _acall(name: str, args: dict[str, Any]) -> Any:
    async with Client(_target()) as client:
        return _parse(await client.call_tool(name, args))


async def _alist() -> list[str]:
    async with Client(_target()) as client:
        res = await client.list_tools()
        return [t.name for t in res.tools]


def call(name: str, **args: Any) -> Any:
    args = {k: v for k, v in args.items() if v is not None}
    return asyncio.run(_acall(name, args))


def list_tools() -> list[str]:
    return asyncio.run(_alist())
