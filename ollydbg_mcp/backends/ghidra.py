"""Ghidra backend, driven through a running GhidraMCP plugin.

The plugin (LaurieWired/GhidraMCP and its forks) serves a small REST surface on
localhost. Fork implementations disagree on path spellings and on whether the
response is text or JSON, so each operation carries an ordered candidate list
and the response is normalised once, here.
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
from .http import read_json, read_text

DEFAULT_GHIDRA_URL = os.environ.get("GHIDRA_MCP_URL", "http://127.0.0.1:8080")

METHODS_PATHS = ("/methods", "/list_methods")
DECOMPILE_PATHS = ("/decompile", "/decompile_function")
DISASM_PATHS = ("/disassemble", "/disassemble_function")
XREF_PATHS = ("/xrefs_to", "/get_xrefs_to")
STRINGS_PATHS = ("/strings", "/get_strings")
SEARCH_PATHS = ("/searchFunctions", "/search_functions")
RENAME_PATHS = ("/renameFunction", "/rename_function")
COMMENT_PATHS = ("/set_decomment", "/set_comment")
METADATA_PATHS = ("/get_metadata", "/metadata", "/program_info")


def _parse(text: str) -> Any:
    stripped = text.strip()
    if not stripped:
        return ""
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return stripped


class GhidraBackend(Backend):
    name = "ghidra"
    label = "Ghidra (GhidraMCP)"
    transport = "http-rest"

    def __init__(self, url: str = DEFAULT_GHIDRA_URL, timeout: float = 20.0) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout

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

    def _get(self, paths: tuple[str, ...], operation: str, **params: Any) -> Any:
        errors: list[str] = []
        for path in paths:
            query = "&".join(f"{key}={value}" for key, value in params.items() if value is not None)
            url = f"{self.url}{path}" + (f"?{query}" if query else "")
            try:
                body, _headers = read_text(url, timeout=self.timeout)
                return _parse(body)
            except BackendError as exc:
                errors.append(str(exc))
        raise UnsupportedOperation(f"ghidra: no working endpoint for {operation}: {errors[-1:]}")

    def _post(self, paths: tuple[str, ...], operation: str, **form: Any) -> Any:
        errors: list[str] = []
        payload = {key: str(value) for key, value in form.items() if value is not None}
        for path in paths:
            url = f"{self.url}{path}"
            try:
                body, _headers = read_text(
                    url, method="POST", form=payload, timeout=self.timeout
                )
                return _parse(body)
            except BackendError as exc:
                errors.append(str(exc))
        raise UnsupportedOperation(f"ghidra: no working endpoint for {operation}: {errors[-1:]}")

    def status(self) -> dict[str, Any]:
        for path in METADATA_PATHS:
            try:
                body, _headers = read_text(f"{self.url}{path}", timeout=self.timeout)
                return {"ok": True, "url": self.url, "metadata": _parse(body)}
            except BackendError:
                continue
        try:
            methods = self._get(METHODS_PATHS, "method listing", limit=1)
            return {"ok": True, "url": self.url, "probe": methods}
        except BackendError as exc:
            return {"ok": False, "url": self.url, "error": str(exc)}

    def open_target(self, path: str, module: str | None = None) -> dict[str, Any]:
        raise UnsupportedOperation(
            "ghidra: import the program in the Ghidra GUI; this adapter attaches to it"
        )

    def functions(
        self, offset: int = 0, limit: int = DEFAULT_PAGE_ITEMS, pattern: str | None = None
    ) -> dict[str, Any]:
        bounded_int(offset, "offset", 1_000_000)
        positive(limit, "limit", MAX_PAGE_ITEMS)
        paths = SEARCH_PATHS if pattern else METHODS_PATHS
        arguments = {"query": pattern} if pattern else {"offset": offset, "limit": limit}
        result = self._get(paths, "function listing", **arguments)
        return {"ok": True, "backend": self.name, "offset": offset, "limit": limit, "items": result}

    def decompile(self, address: str | None = None, name: str | None = None) -> dict[str, Any]:
        arguments: dict[str, Any] = {}
        if address is not None:
            arguments["address"] = normalize_address(address)
        elif name:
            arguments["name"] = name
        else:
            raise ValueError("address or name is required")
        result = self._get(DECOMPILE_PATHS, "decompile", **arguments)
        return {"ok": True, "backend": self.name, **arguments, "decompilation": result}

    def disassemble(self, address: str | None = None, count: int = 32) -> dict[str, Any]:
        if address is None:
            raise ValueError("address is required")
        positive(count, "count", 32)
        canonical = normalize_address(address)
        result = self._get(DISASM_PATHS, "disassembly", address=canonical)
        return {"ok": True, "backend": self.name, "address": canonical, "disassembly": result}

    def xrefs(self, address: str, direction: str = "to") -> dict[str, Any]:
        if direction not in {"to", "from"}:
            raise ValueError("direction must be 'to' or 'from'")
        canonical = normalize_address(address)
        paths = XREF_PATHS if direction == "to" else ("/xrefs_from",)
        result = self._get(paths, "xrefs", address=canonical)
        return {"ok": True, "backend": self.name, "address": canonical, "direction": direction,
                "xrefs": result}

    def strings(
        self, offset: int = 0, limit: int = DEFAULT_PAGE_ITEMS, pattern: str | None = None
    ) -> dict[str, Any]:
        bounded_int(offset, "offset", 1_000_000)
        positive(limit, "limit", MAX_PAGE_ITEMS)
        arguments: dict[str, Any] = {"offset": offset, "limit": limit}
        if pattern:
            arguments["filter"] = pattern
        result = self._get(STRINGS_PATHS, "strings", **arguments)
        return {"ok": True, "backend": self.name, "offset": offset, "limit": limit, "items": result}

    def rename(self, address: str, new_name: str, confirm: bool = False) -> dict[str, Any]:
        if not confirm:
            raise BackendError("ghidra: pass confirm=true to rename in the database")
        canonical = normalize_address(address)
        result = self._post(
            RENAME_PATHS, "rename", address=canonical, newName=new_name, new_name=new_name
        )
        return {"ok": True, "backend": self.name, "address": canonical, "name": new_name,
                "result": result}

    def comment(self, address: str, text: str, confirm: bool = False) -> dict[str, Any]:
        if not confirm:
            raise BackendError("ghidra: pass confirm=true to write a comment into the database")
        canonical = normalize_address(address)
        result = self._post(COMMENT_PATHS, "comment", address=canonical, comment=text)
        return {"ok": True, "backend": self.name, "address": canonical, "result": result}


def probe(url: str = DEFAULT_GHIDRA_URL, timeout: float = 5.0) -> dict[str, Any]:
    return GhidraBackend(url, timeout).status()


def read_json_probe(url: str) -> Any:
    """Small helper kept for callers that only need a JSON probe."""
    return read_json(url)
