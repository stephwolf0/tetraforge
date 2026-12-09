"""REA backend: attach to a REA MCP server as a peer analyser.

REA owns its own engine selection (Ghidra, Hopper, IDA, Kuna, JavaScript, ...),
so this adapter does not guess tool names. It initialises the session, reads
``tools/list`` once, and resolves each operation by pattern against the tools
the connected server actually advertises. A server that lacks an operation
raises :class:`UnsupportedOperation` instead of returning a fabricated answer.
"""

from __future__ import annotations

import json
import os
import shutil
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
from .mcp_client import McpHttpSession, McpStdioSession

DEFAULT_REA_URL = os.environ.get("REA_MCP_URL", "")
DEFAULT_REA_COMMAND = os.environ.get("REA_MCP_COMMAND", "")
DEFAULT_REA_PACKAGE = os.environ.get("REA_MCP_PACKAGE", "rea-agents")

OPEN_TOOLS = ("open_binary", "open_target", "analyze_binary")
DECOMPILE_TOOLS = ("analyze_function", "decompile_function", "decompile")
DISASM_TOOLS = ("disassemble_function", "get_disassembly", "disassemble")
FUNCTION_LIST_TOOLS = ("list_functions", "get_functions", "binary_overview")
FUNCTION_SEARCH_TOOLS = ("search_functions", "find_function", "search_functions_by_name")
XREF_TOOLS = ("get_xrefs", "xrefs_to", "find_xrefs", "cross_references")
STRING_TOOLS = ("search_strings", "list_strings", "get_strings")


def _unwrap(result: dict[str, Any]) -> Any:
    content = result.get("content")
    if isinstance(content, list):
        parts = [
            entry.get("text", "")
            for entry in content
            if isinstance(entry, dict) and entry.get("type") == "text"
        ]
        joined = "\n".join(part for part in parts if part)
        if result.get("isError") is True:
            raise BackendError(joined or "REA reported a tool error")
        if joined:
            try:
                return json.loads(joined)
            except ValueError:
                return joined
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        return structured
    return result


def default_command() -> list[str] | None:
    """Resolve a launch command without starting anything."""
    if DEFAULT_REA_COMMAND:
        return DEFAULT_REA_COMMAND.split()
    executable = shutil.which("rea")
    if executable:
        return [executable]
    npx = shutil.which("npx")
    if npx:
        return [npx, "-y", DEFAULT_REA_PACKAGE]
    return None


class ReaBackend(Backend):
    name = "rea"
    label = "REA (peer analysis engine)"
    transport = "mcp"

    def __init__(
        self,
        url: str | None = None,
        command: list[str] | None = None,
        timeout: float = 120.0,
    ) -> None:
        self.url = url or DEFAULT_REA_URL
        self.command = command if command is not None else (None if self.url else default_command())
        self.timeout = timeout
        self._session: McpHttpSession | McpStdioSession | None = None
        self._tools: dict[str, str] = {}

    def endpoint(self) -> str:
        if self.url:
            return self.url
        return " ".join(self.command or []) or "not configured"

    def capabilities(self) -> dict[str, bool]:
        return {
            "status": True,
            "open_target": True,
            "functions": True,
            "decompile": True,
            "disassemble": True,
            "xrefs": True,
            "strings": True,
            "rename": False,
            "comment": False,
            "live_state": False,
            "generic_passthrough": True,
        }

    def session(self) -> McpHttpSession | McpStdioSession:
        if self._session is not None:
            return self._session
        if self.url:
            self._session = McpHttpSession(self.url, timeout=min(self.timeout, 30.0))
        elif self.command:
            self._session = McpStdioSession(self.command, timeout=self.timeout)
        else:
            raise BackendError(
                "rea: no endpoint configured; set REA_MCP_URL or REA_MCP_COMMAND"
            )
        return self._session

    def tools(self) -> dict[str, str]:
        if not self._tools:
            advertised = self.session().list_tools()
            self._tools = {
                str(tool.get("name")): str(tool.get("description") or "")
                for tool in advertised
                if tool.get("name")
            }
        return self._tools

    def _pick(self, candidates: tuple[str, ...], operation: str) -> str:
        available = self.tools()
        for candidate in candidates:
            if candidate in available:
                return candidate
        for candidate in candidates:
            for name in available:
                if candidate in name:
                    return name
        raise UnsupportedOperation(
            f"rea: no tool for {operation}; server advertises {sorted(available)[:12]}"
        )

    def _call(self, candidates: tuple[str, ...], operation: str, **arguments: Any) -> Any:
        tool = self._pick(candidates, operation)
        return _unwrap(self.session().call_tool(tool, arguments))

    def status(self, probe: bool = False) -> dict[str, Any]:
        detail: dict[str, Any] = {
            "url": self.url or None,
            "command": self.command,
            "probe": probe,
        }
        if not self.command and not self.url:
            return {"ok": False, "error": "rea: no endpoint configured", **detail}
        if not probe:
            return {"ok": True, "attached": False, **detail}
        try:
            self.session().initialize()
            detail["tools"] = len(self.tools())
            detail["attached"] = True
            return {"ok": True, **detail}
        except BackendError as exc:
            return {"ok": False, "error": str(exc), "attached": False, **detail}

    def open_target(self, path: str, module: str | None = None) -> dict[str, Any]:
        arguments: dict[str, Any] = {"path": path}
        if module:
            arguments["module"] = module
        result = self._call(OPEN_TOOLS, "open", **arguments)
        return {"ok": True, "backend": self.name, "path": path, "result": result}

    def functions(
        self, offset: int = 0, limit: int = DEFAULT_PAGE_ITEMS, pattern: str | None = None
    ) -> dict[str, Any]:
        bounded_int(offset, "offset", 1_000_000)
        positive(limit, "limit", MAX_PAGE_ITEMS)
        if pattern:
            result = self._call(
                FUNCTION_SEARCH_TOOLS, "function search", query=pattern, offset=offset, limit=limit
            )
        else:
            result = self._call(
                FUNCTION_LIST_TOOLS, "function listing", offset=offset, limit=limit
            )
        return {"ok": True, "backend": self.name, "offset": offset, "limit": limit, "items": result}

    def decompile(self, address: str | None = None, name: str | None = None) -> dict[str, Any]:
        arguments: dict[str, Any] = {"detail": "summary"}
        if address is not None:
            arguments["address"] = normalize_address(address)
        elif name:
            arguments["name"] = name
        else:
            raise ValueError("address or name is required")
        result = self._call(DECOMPILE_TOOLS, "decompile", **arguments)
        return {"ok": True, "backend": self.name, **arguments, "result": result}

    def disassemble(self, address: str | None = None, count: int = 32) -> dict[str, Any]:
        if address is None:
            raise ValueError("address is required")
        positive(count, "count", 32)
        canonical = normalize_address(address)
        result = self._call(DISASM_TOOLS, "disassembly", address=canonical, count=count)
        return {"ok": True, "backend": self.name, "address": canonical, "result": result}

    def xrefs(self, address: str, direction: str = "to") -> dict[str, Any]:
        canonical = normalize_address(address)
        result = self._call(XREF_TOOLS, "xrefs", address=canonical, direction=direction)
        return {"ok": True, "backend": self.name, "address": canonical, "direction": direction,
                "xrefs": result}

    def strings(
        self, offset: int = 0, limit: int = DEFAULT_PAGE_ITEMS, pattern: str | None = None
    ) -> dict[str, Any]:
        bounded_int(offset, "offset", 1_000_000)
        positive(limit, "limit", MAX_PAGE_ITEMS)
        arguments: dict[str, Any] = {"offset": offset, "limit": limit}
        if pattern:
            arguments["pattern"] = pattern
        result = self._call(STRING_TOOLS, "strings", **arguments)
        return {"ok": True, "backend": self.name, "offset": offset, "limit": limit, "items": result}

    def call(self, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Raw passthrough so callers can reach tools this adapter does not model."""
        if tool not in self.tools():
            raise BackendError(f"rea: tool {tool!r} is not advertised by the server")
        return {"ok": True, "backend": self.name, "tool": tool,
                "result": _unwrap(self.session().call_tool(tool, arguments or {}))}

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
            self._session = None
        self._tools = {}
