"""IDA Pro backend, driven through an existing ida-pro-mcp instance.

The bridge deliberately reuses `mrexodia/ida-pro-mcp` instead of embedding an
IDA SDK client: IDA must own its own process, and the HTTP MCP endpoint already
exposes every operation this adapter needs.
"""

from __future__ import annotations

import json
import os
from typing import Any

from .base import (
    DEFAULT_PAGE_ITEMS,
    MAX_PAGE_ITEMS,
    Backend,
    BackendError,
    UnsupportedOperation,
    bounded_int,
    normalize_address,
    positive,
)
from .mcp_client import McpHttpSession

DEFAULT_IDA_URL = os.environ.get("IDA_MCP_URL", "http://127.0.0.1:13337/mcp")

# Candidate tool names, newest first. The adapter picks the first one the live
# server actually advertises so a version bump degrades to the previous spelling
# instead of failing outright.
FUNCTION_LIST_TOOLS = ("list_functions", "get_functions", "list_functions_paginated")
FUNCTION_SEARCH_TOOLS = ("search_functions_by_name", "search_functions")
DECOMPILE_TOOLS = ("decompile_function", "decompile")
DISASM_TOOLS = ("disassemble_function", "disassemble")
XREF_TOOLS = ("get_xrefs_to", "xrefs_to")
STRING_TOOLS = ("get_strings", "list_strings")
RENAME_TOOLS = ("rename_function", "set_function_name")
COMMENT_TOOLS = ("set_comment", "set_decompiler_comment")
METADATA_TOOLS = ("get_metadata", "metadata")


def _unwrap(result: dict[str, Any]) -> Any:
    """Flatten an MCP tool result into JSON when the payload is JSON."""
    content = result.get("content")
    if isinstance(content, list):
        texts = [
            entry.get("text", "")
            for entry in content
            if isinstance(entry, dict) and entry.get("type") == "text"
        ]
        joined = "\n".join(text for text in texts if text)
        if result.get("isError") is True:
            raise BackendError(joined or "backend reported a tool error")
        if joined:
            try:
                return json.loads(joined)
            except json.JSONDecodeError:
                return joined
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        return structured
    return result


class IdaBackend(Backend):
    name = "ida"
    label = "IDA Pro (ida-pro-mcp)"
    transport = "http-mcp"

    def __init__(self, url: str = DEFAULT_IDA_URL, timeout: float = 20.0) -> None:
        self.url = url
        self.session = McpHttpSession(url, timeout=timeout)
        self._tools: set[str] | None = None

    def endpoint(self) -> str:
        return self.url

    def capabilities(self) -> dict[str, bool]:
        return {
            "status": True,
            "open_target": False,
            "functions": True,
            "decompile": True,
            "disassemble": True,
            "xrefs": True,
            "strings": True,
            "rename": True,
            "comment": True,
            "live_state": False,
        }

    def tools(self) -> set[str]:
        if self._tools is None:
            try:
                self._tools = {tool.get("name", "") for tool in self.session.list_tools()}
            except BackendError:
                self._tools = set()
        return self._tools

    def _tool(self, candidates: tuple[str, ...], operation: str) -> str:
        available = self.tools()
        for candidate in candidates:
            if candidate in available:
                return candidate
        raise UnsupportedOperation(
            f"ida: no tool for {operation}; server advertises {sorted(available)[:12]}"
        )

    def _call(self, candidates: tuple[str, ...], operation: str, **arguments: Any) -> Any:
        tool = self._tool(candidates, operation)
        return _unwrap(self.session.call_tool(tool, arguments))

    def status(self) -> dict[str, Any]:
        try:
            self.session.initialize()
            metadata = self._call(METADATA_TOOLS, "metadata")
        except BackendError as exc:
            return {"ok": False, "error": str(exc), "url": self.url}
        return {"ok": True, "url": self.url, "metadata": metadata, "tools": len(self.tools())}

    def open_target(self, path: str, module: str | None = None) -> dict[str, Any]:
        raise UnsupportedOperation(
            "ida: open the database in IDA first; this adapter attaches to an existing instance"
        )

    def functions(
        self, offset: int = 0, limit: int = DEFAULT_PAGE_ITEMS, pattern: str | None = None
    ) -> dict[str, Any]:
        bounded_int(offset, "offset", 1_000_000)
        positive(limit, "limit", MAX_PAGE_ITEMS)
        if pattern:
            result = self._call(
                FUNCTION_SEARCH_TOOLS, "function search", query=pattern, offset=offset, count=limit
            )
        else:
            result = self._call(FUNCTION_LIST_TOOLS, "function listing", offset=offset, count=limit)
        return {"ok": True, "backend": self.name, "offset": offset, "limit": limit, "items": result}

    def decompile(self, address: str | None = None, name: str | None = None) -> dict[str, Any]:
        if address is None:
            if not name:
                raise ValueError("address or name is required")
            target = self._call(
                ("get_function_by_name", "function_by_name"), "function lookup", name=name
            )
            address = target.get("address") if isinstance(target, dict) else None
            if not address:
                raise BackendError(f"ida: no function named {name!r}")
        canonical = normalize_address(address)
        result = self._call(DECOMPILE_TOOLS, "decompile", address=canonical)
        return {"ok": True, "backend": self.name, "address": canonical, "decompilation": result}

    def disassemble(self, address: str | None = None, count: int = 32) -> dict[str, Any]:
        if address is None:
            raise ValueError("address is required")
        positive(count, "count", 32)
        canonical = normalize_address(address)
        result = self._call(DISASM_TOOLS, "disassembly", address=canonical)
        return {"ok": True, "backend": self.name, "address": canonical, "disassembly": result}

    def xrefs(self, address: str, direction: str = "to") -> dict[str, Any]:
        if direction not in {"to", "from"}:
            raise ValueError("direction must be 'to' or 'from'")
        canonical = normalize_address(address)
        tool = XREF_TOOLS if direction == "to" else ("get_xrefs_from",)
        result = self._call(tool, "xrefs", address=canonical)
        return {"ok": True, "backend": self.name, "address": canonical, "direction": direction,
                "xrefs": result}

    def strings(
        self, offset: int = 0, limit: int = DEFAULT_PAGE_ITEMS, pattern: str | None = None
    ) -> dict[str, Any]:
        bounded_int(offset, "offset", 1_000_000)
        positive(limit, "limit", MAX_PAGE_ITEMS)
        arguments: dict[str, Any] = {"offset": offset, "count": limit}
        if pattern:
            arguments["regex"] = pattern
        result = self._call(STRING_TOOLS, "strings", **arguments)
        return {"ok": True, "backend": self.name, "offset": offset, "limit": limit, "items": result}

    def rename(self, address: str, new_name: str, confirm: bool = False) -> dict[str, Any]:
        if not confirm:
            raise BackendError("ida: pass confirm=true to rename in the database")
        canonical = normalize_address(address)
        result = self._call(
            RENAME_TOOLS, "rename", function_address=canonical, new_name=new_name
        )
        return {"ok": True, "backend": self.name, "address": canonical, "name": new_name,
                "result": result}

    def comment(self, address: str, text: str, confirm: bool = False) -> dict[str, Any]:
        if not confirm:
            raise BackendError("ida: pass confirm=true to write a comment into the database")
        canonical = normalize_address(address)
        result = self._call(COMMENT_TOOLS, "comment", address=canonical, comment=text)
        return {"ok": True, "backend": self.name, "address": canonical, "result": result}
