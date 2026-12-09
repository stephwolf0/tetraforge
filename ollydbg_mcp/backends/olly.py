"""OllyDbg 1.10 backend: the live debugger reached through the named pipe."""

from __future__ import annotations

from typing import Any

from ..client import OllyBridgeClient
from ..protocol import BridgeError
from .base import (
    DEFAULT_PAGE_ITEMS,
    Backend,
    BackendError,
    UnsupportedOperation,
    normalize_address,
    positive,
)


class OllyBackend(Backend):
    name = "olly"
    label = "OllyDbg 1.10 (live)"
    transport = "named-pipe"

    def __init__(self, client: OllyBridgeClient | None = None) -> None:
        self.client = client or OllyBridgeClient()

    def endpoint(self) -> str:
        return self.client.pipe_name

    def capabilities(self) -> dict[str, bool]:
        return {
            "status": True,
            "open_target": False,
            "functions": False,
            "decompile": False,
            "disassemble": True,
            "xrefs": False,
            "strings": False,
            "rename": True,
            "comment": True,
            "live_state": True,
        }

    def status(self) -> dict[str, Any]:
        try:
            native = self.client.status()
        except BridgeError as exc:
            return {"ok": False, "error": str(exc), "pipe_name": self.client.pipe_name}
        return {"ok": native.get("ok") is True, "native": native}

    def open_target(self, path: str, module: str | None = None) -> dict[str, Any]:
        raise UnsupportedOperation(
            "olly: the bridge cannot launch a debuggee; open it with "
            "start_olly_bridge.ps1 -TargetExe or the OllyDbg File menu"
        )

    def disassemble(self, address: str | None = None, count: int = 32) -> dict[str, Any]:
        positive(count, "count", 32)
        target = normalize_address(address) if address is not None else self._current_eip()
        native = self.client.read_disasm(target, count)
        return {
            "ok": native.get("ok") is True,
            "backend": self.name,
            "address": native.get("address", target),
            "lines": native.get("lines", []),
        }

    def _current_eip(self) -> str:
        eip = self.client.get_eip()
        value = eip.get("eip")
        if not value:
            raise BackendError("olly: no active EIP; pause the debuggee first")
        return normalize_address(value)

    def xrefs(self, address: str, direction: str = "to") -> dict[str, Any]:
        raise UnsupportedOperation("olly: the bridge does not expose xref analysis")

    def strings(
        self, offset: int = 0, limit: int = DEFAULT_PAGE_ITEMS, pattern: str | None = None
    ) -> dict[str, Any]:
        raise UnsupportedOperation("olly: use IDA, Ghidra or REA for string listing")

    def rename(self, address: str, new_name: str, confirm: bool = False) -> dict[str, Any]:
        if not confirm:
            raise BackendError("olly: pass confirm=true to write a label into the database")
        native = self.client.set_label(address, new_name)
        return {"ok": native.get("ok") is True, "backend": self.name, "native": native}

    def comment(self, address: str, text: str, confirm: bool = False) -> dict[str, Any]:
        if not confirm:
            raise BackendError("olly: pass confirm=true to write a comment into the database")
        native = self.client.set_comment(address, text)
        return {"ok": native.get("ok") is True, "backend": self.name, "native": native}

    # Live-debugger operations that have no static equivalent.
    def snapshot(self, stack_size: int = 64, disasm_count: int = 8) -> dict[str, Any]:
        return self.client.snapshot(stack_size, disasm_count)

    def registers(self) -> dict[str, Any]:
        return self.client.get_registers()

    def memory(self, address: str, size: int) -> dict[str, Any]:
        return self.client.read_memory(address, size)

    def breakpoint_set(self, address: str, hardware: bool = False) -> dict[str, Any]:
        if hardware:
            return self.client.set_hardware_breakpoint(address)
        return self.client.set_breakpoint(address)

    def run_to(self, address: str, timeout_seconds: float = 10.0) -> dict[str, Any]:
        return self.client.run_to_address(address, timeout_seconds=timeout_seconds)

    def write_memory(self, address: str, hex_bytes: str, confirm: bool = False) -> dict[str, Any]:
        return self.client.write_memory(address, hex_bytes, confirm=confirm)

    def modules(self) -> dict[str, Any]:
        return self.client.list_modules()

    def breakpoints(self) -> dict[str, Any]:
        return self.client.list_breakpoints()
