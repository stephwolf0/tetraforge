"""Backend registry and operation routing.

Routing policy is explicit rather than magic: a caller may name a preferred
backend, otherwise the registry walks a fixed order and returns the first real
answer. Every attempt is reported, so a partial fan-out never hides a backend
that failed.
"""

from __future__ import annotations

import os
from typing import Any

from ..client import OllyBridgeClient
from .base import Backend, BackendError, UnsupportedOperation
from .ghidra import GhidraBackend
from .ida import IdaBackend
from .olly import OllyBackend
from .rea import ReaBackend

DEFAULT_ORDER = "olly,ida,ghidra,rea"
DEFAULT_STATIC_ORDER = ("ida", "ghidra", "rea", "olly")

FACTORIES = {
    "olly": OllyBackend,
    "ida": IdaBackend,
    "ghidra": GhidraBackend,
    "rea": ReaBackend,
}


def enabled_names() -> list[str]:
    raw = os.environ.get("OLLYDBG_MCP_BACKENDS", DEFAULT_ORDER)
    names = [name.strip().lower() for name in raw.split(",") if name.strip()]
    return [name for name in names if name in FACTORIES]


class BackendRegistry:
    def __init__(self, backends: dict[str, Backend] | None = None) -> None:
        self.backends: dict[str, Backend] = backends or {}
        self.order: list[str] = list(self.backends)

    @classmethod
    def from_env(cls, olly_client: OllyBridgeClient | None = None) -> BackendRegistry:
        backends: dict[str, Backend] = {}
        for name in enabled_names():
            if name == "olly":
                backends[name] = OllyBackend(olly_client)
            elif name == "rea":
                backends[name] = ReaBackend()
            else:
                backends[name] = FACTORIES[name]()
        return cls(backends)

    def get(self, name: str) -> Backend:
        try:
            return self.backends[name.lower()]
        except KeyError as exc:
            raise BackendError(
                f"unknown backend {name!r}; enabled: {sorted(self.backends)}"
            ) from exc

    def names(self) -> list[str]:
        return list(self.order)

    def status(self, probe: bool = False) -> dict[str, Any]:
        entries: list[dict[str, Any]] = []
        for name in self.order:
            backend = self.backends[name]
            entry: dict[str, Any] = {
                "name": backend.name,
                "label": backend.label,
                "transport": backend.transport,
                "endpoint": backend.endpoint(),
                "capabilities": backend.capabilities(),
            }
            try:
                if isinstance(backend, ReaBackend):
                    entry["status"] = backend.status(probe=probe)
                else:
                    entry["status"] = backend.status()
            except BackendError as exc:
                entry["status"] = {"ok": False, "error": str(exc)}
            entries.append(entry)
        return {
            "ok": any(entry["status"].get("ok") for entry in entries),
            "order": self.order,
            "backends": entries,
        }

    def _candidates(self, prefer: str | None) -> list[Backend]:
        if prefer:
            return [self.get(prefer)]
        ordered = [name for name in DEFAULT_STATIC_ORDER if name in self.backends]
        ordered += [name for name in self.order if name not in ordered]
        return [self.backends[name] for name in ordered]

    def route(
        self,
        operation: str,
        prefer: str | None = None,
        **arguments: Any,
    ) -> dict[str, Any]:
        """Return the first successful answer, plus the attempts that failed."""
        attempts: list[dict[str, Any]] = []
        for backend in self._candidates(prefer):
            handler = getattr(backend, operation, None)
            if handler is None or not backend.capabilities().get(operation, False):
                attempts.append({"backend": backend.name, "skipped": "unsupported"})
                continue
            try:
                result = handler(**arguments)
            except (UnsupportedOperation, BackendError, ValueError, TypeError) as exc:
                attempts.append({"backend": backend.name, "error": str(exc)})
                continue
            except OSError as exc:
                attempts.append({"backend": backend.name, "error": str(exc)})
                continue
            return {"ok": True, "backend": backend.name, "result": result, "attempts": attempts}
        return {
            "ok": False,
            "error": f"no backend satisfied {operation}",
            "attempts": attempts,
        }

    def fan_out(self, operation: str, **arguments: Any) -> dict[str, Any]:
        """Ask every capable backend and keep the results side by side."""
        results: list[dict[str, Any]] = []
        for name in self.order:
            backend = self.backends[name]
            if not backend.capabilities().get(operation, False):
                results.append({"backend": name, "supported": False})
                continue
            handler = getattr(backend, operation, None)
            try:
                assert handler is not None
                results.append({"backend": name, "supported": True, "ok": True,
                                "result": handler(**arguments)})
            except (BackendError, UnsupportedOperation, ValueError, TypeError, OSError) as exc:
                results.append({"backend": name, "supported": True, "ok": False,
                                "error": str(exc)})
        return {
            "ok": any(entry.get("ok") for entry in results),
            "operation": operation,
            "results": results,
        }

    def close(self) -> None:
        for backend in self.backends.values():
            closer = getattr(backend, "close", None)
            if callable(closer):
                closer()
