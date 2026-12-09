"""Common contract shared by every reverse-engineering backend."""

from __future__ import annotations

from typing import Any

MAX_ADDRESS_32 = 0xFFFFFFFF
MAX_ADDRESS_64 = 0xFFFFFFFFFFFFFFFF
DEFAULT_PAGE_ITEMS = 50
MAX_PAGE_ITEMS = 200


class BackendError(RuntimeError):
    """Raised when a backend cannot satisfy a request."""


class UnsupportedOperation(BackendError):
    """Raised when a reachable backend does not implement an operation."""


def normalize_address(value: str | int) -> str:
    """Return a canonical address such as ``0x00401000`` or ``0x140001000``.

    Debuggers disagree about width. OllyDbg is strictly 32-bit, IDA and Ghidra
    are not. Addresses below ``0x100000000`` are rendered with eight digits so
    the same target address compares equal across every backend.
    """
    if isinstance(value, bool):
        raise ValueError("address must be an integer or hexadecimal string")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        text = value.strip().replace("_", "")
        if not text:
            raise ValueError("address must not be empty")
        digits = text[2:] if text.lower().startswith("0x") else text
        try:
            parsed = int(digits, 16)
        except ValueError as exc:
            raise ValueError(f"invalid hexadecimal address: {value!r}") from exc
    else:
        raise ValueError("address must be an integer or hexadecimal string")

    if not 0 <= parsed <= MAX_ADDRESS_64:
        raise ValueError("address must fit in an unsigned 64-bit value")
    width = 8 if parsed <= MAX_ADDRESS_32 else 16
    return f"0x{parsed:0{width}X}"


def address_value(value: str | int) -> int:
    return int(normalize_address(value), 16)


def bounded_int(value: int, name: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if not 0 <= value <= maximum:
        raise ValueError(f"{name} must be between 0 and {maximum}")
    return value


def positive(value: int | float, name: str, maximum: int | float | None = None) -> None:
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")


class Backend:
    """One debugger or analyser exposed through a single tool surface.

    Every operation returns a JSON-serialisable mapping. Backends that cannot
    perform an operation raise :class:`UnsupportedOperation` instead of
    returning a plausible-looking empty result.
    """

    name: str = "backend"
    label: str = "Backend"
    transport: str = "unknown"

    def endpoint(self) -> str:
        return ""

    def capabilities(self) -> dict[str, bool]:
        return {
            "status": True,
            "open_target": False,
            "functions": False,
            "decompile": False,
            "disassemble": False,
            "xrefs": False,
            "strings": False,
            "rename": False,
            "comment": False,
            "live_state": False,
        }

    def status(self) -> dict[str, Any]:
        raise BackendError(f"{self.name}: status is not implemented")

    def open_target(self, path: str, module: str | None = None) -> dict[str, Any]:
        raise UnsupportedOperation(f"{self.name}: open_target is not supported")

    def functions(
        self, offset: int = 0, limit: int = DEFAULT_PAGE_ITEMS, pattern: str | None = None
    ) -> dict[str, Any]:
        raise UnsupportedOperation(f"{self.name}: function listing is not supported")

    def decompile(self, address: str | None = None, name: str | None = None) -> dict[str, Any]:
        raise UnsupportedOperation(f"{self.name}: decompilation is not supported")

    def disassemble(self, address: str | None = None, count: int = 32) -> dict[str, Any]:
        raise UnsupportedOperation(f"{self.name}: disassembly is not supported")

    def xrefs(self, address: str, direction: str = "to") -> dict[str, Any]:
        raise UnsupportedOperation(f"{self.name}: cross references are not supported")

    def strings(
        self, offset: int = 0, limit: int = DEFAULT_PAGE_ITEMS, pattern: str | None = None
    ) -> dict[str, Any]:
        raise UnsupportedOperation(f"{self.name}: string listing is not supported")

    def rename(self, address: str, new_name: str, confirm: bool = False) -> dict[str, Any]:
        raise UnsupportedOperation(f"{self.name}: renaming is not supported")

    def comment(self, address: str, text: str, confirm: bool = False) -> dict[str, Any]:
        raise UnsupportedOperation(f"{self.name}: comments are not supported")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BackendError(message)


def describe(backend: Backend, ok: bool, **detail: Any) -> dict[str, Any]:
    return {
        "name": backend.name,
        "label": backend.label,
        "transport": backend.transport,
        "endpoint": backend.endpoint(),
        "ok": ok,
        "capabilities": backend.capabilities(),
        **detail,
    }
