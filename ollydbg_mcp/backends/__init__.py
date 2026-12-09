"""Backend adapters that let one MCP server drive several analysers."""

from __future__ import annotations

from .base import (
    DEFAULT_PAGE_ITEMS,
    MAX_PAGE_ITEMS,
    Backend,
    BackendError,
    UnsupportedOperation,
    address_value,
    normalize_address,
)
from .ghidra import GhidraBackend
from .ida import IdaBackend
from .mcp_client import McpHttpSession, McpStdioSession
from .olly import OllyBackend
from .rea import ReaBackend
from .registry import BackendRegistry

__all__ = [
    "DEFAULT_PAGE_ITEMS",
    "MAX_PAGE_ITEMS",
    "Backend",
    "BackendError",
    "BackendRegistry",
    "GhidraBackend",
    "IdaBackend",
    "McpHttpSession",
    "McpStdioSession",
    "OllyBackend",
    "ReaBackend",
    "UnsupportedOperation",
    "address_value",
    "normalize_address",
]
