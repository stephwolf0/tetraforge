"""MCP bridge for OllyDbg 1.10 with IDA, Ghidra and REA backends."""

from .backends import (
    Backend,
    BackendError,
    BackendRegistry,
    GhidraBackend,
    IdaBackend,
    OllyBackend,
    ReaBackend,
    UnsupportedOperation,
)
from .client import OllyBridgeClient
from .pe import inspect_pe
from .protocol import BridgeError, normalize_address
from .server import build_server
from .transport import NamedPipeTransport
from .unpack import (
    dllmain_plan,
    find_entry,
    plan_unpack,
    scan_dllmain,
    scan_stub,
    verify_oep,
    vmp_plan,
)

__all__ = [
    "Backend",
    "BackendError",
    "BackendRegistry",
    "BridgeError",
    "GhidraBackend",
    "IdaBackend",
    "NamedPipeTransport",
    "OllyBackend",
    "OllyBridgeClient",
    "ReaBackend",
    "UnsupportedOperation",
    "build_server",
    "dllmain_plan",
    "find_entry",
    "inspect_pe",
    "normalize_address",
    "plan_unpack",
    "scan_dllmain",
    "scan_stub",
    "verify_oep",
    "vmp_plan",
]
