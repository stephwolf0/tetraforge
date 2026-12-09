from __future__ import annotations

from typing import Any

import pytest

from ollydbg_mcp.backends import (
    Backend,
    BackendError,
    BackendRegistry,
    GhidraBackend,
    IdaBackend,
    ReaBackend,
    UnsupportedOperation,
    mcp_client,
    normalize_address,
)


class MemoryBackend(Backend):
    def __init__(self, name: str, *, answer: bool = True) -> None:
        self.name = name
        self.label = name
        self.transport = "memory"
        self.answer = answer
        self.calls: list[dict[str, Any]] = []

    def capabilities(self) -> dict[str, bool]:
        return {"decompile": True, "disassemble": True, "functions": True}

    def decompile(self, address: str | None = None, name: str | None = None) -> dict[str, Any]:
        self.calls.append({"address": address, "name": name})
        if not self.answer:
            raise BackendError(f"{self.name} is down")
        return {"ok": True, "backend": self.name, "text": "int main(void) { return 0; }"}


def test_normalize_address_keeps_width_consistent() -> None:
    assert normalize_address("401000") == "0x00401000"
    assert normalize_address(0x401000) == "0x00401000"
    assert normalize_address("0x140001000") == "0x0000000140001000"
    assert normalize_address(0xFFFFFFFF) == "0xFFFFFFFF"


@pytest.mark.parametrize("value", ["", "zzz", -1, 0x1_0000_0000_0000_0000, True])
def test_normalize_address_rejects_invalid_input(value: object) -> None:
    with pytest.raises(ValueError):
        normalize_address(value)  # type: ignore[arg-type]


def test_route_skips_unsupported_backends() -> None:
    silent = MemoryBackend("silent", answer=False)
    working = MemoryBackend("working")
    registry = BackendRegistry({"silent": silent, "working": working})
    registry.order = ["silent", "working"]

    result = registry.route("decompile", None, address="0x401000", name=None)

    assert result["ok"] is True
    assert result["backend"] == "working"
    assert result["attempts"][0]["backend"] == "silent"
    assert "down" in result["attempts"][0]["error"]


def test_route_honours_an_explicit_backend() -> None:
    first = MemoryBackend("first")
    second = MemoryBackend("second")
    registry = BackendRegistry({"first": first, "second": second})
    registry.order = ["first", "second"]

    result = registry.route("decompile", "second", address="0x401000", name=None)

    assert result["backend"] == "second"
    assert first.calls == []


def test_route_reports_total_failure() -> None:
    registry = BackendRegistry({"dead": MemoryBackend("dead", answer=False)})
    registry.order = ["dead"]

    result = registry.route("decompile", None, address="0x401000", name=None)

    assert result["ok"] is False
    assert result["attempts"][0]["error"].startswith("dead is down")


def test_route_rejects_unknown_backend() -> None:
    registry = BackendRegistry({"ida": MemoryBackend("ida")})
    with pytest.raises(BackendError, match="unknown backend"):
        registry.route("decompile", "nope", address=None, name=None)


def test_fan_out_keeps_working_and_failing_results_side_by_side() -> None:
    registry = BackendRegistry(
        {"good": MemoryBackend("good"), "bad": MemoryBackend("bad", answer=False)}
    )
    registry.order = ["good", "bad"]

    result = registry.fan_out("decompile", address="0x401000", name=None)

    assert result["ok"] is True
    assert [entry["ok"] for entry in result["results"]] == [True, False]


class FakeIdaSession:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def initialize(self) -> dict[str, Any]:
        return {"ok": True}

    def list_tools(self) -> list[dict[str, Any]]:
        return [{"name": "decompile_function"}, {"name": "get_metadata"}]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append((name, arguments or {}))
        if name == "get_metadata":
            return {"content": [{"type": "text", "text": '{"arch":"x86"}'}]}
        return {"content": [{"type": "text", "text": "int f(void){return 1;}"}]}


def test_ida_backend_selects_an_advertised_tool() -> None:
    backend = IdaBackend("http://127.0.0.1:13337/mcp")
    backend.session = FakeIdaSession()  # type: ignore[assignment]
    backend._tools = None

    result = backend.decompile("401000")

    assert result["address"] == "0x00401000"
    assert result["decompilation"] == "int f(void){return 1;}"
    assert backend.session.calls[0][0] == "decompile_function"  # type: ignore[attr-defined]


def test_ida_backend_reports_missing_tools() -> None:
    backend = IdaBackend("http://127.0.0.1:13337/mcp")
    backend.session = FakeIdaSession()  # type: ignore[assignment]
    backend._tools = {"get_metadata"}

    with pytest.raises(UnsupportedOperation, match="no tool for decompile"):
        backend.decompile("401000")


def test_ghidra_backend_falls_back_across_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def fake_read_text(url: str, **_: Any) -> tuple[str, dict[str, str]]:
        seen.append(url)
        if "/decompile?" in url:
            return "int ghidra_view(void) { return 2; }", {}
        raise BackendError("404")

    monkeypatch.setattr("ollydbg_mcp.backends.ghidra.read_text", fake_read_text)
    backend = GhidraBackend("http://127.0.0.1:8080")

    result = backend.decompile("401000")

    assert result["decompilation"].startswith("int ghidra_view")
    assert any("/decompile?" in url for url in seen)


def test_ghidra_backend_status_reports_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_read_text(url: str, **_: Any) -> tuple[str, dict[str, str]]:
        raise BackendError(f"cannot reach {url}")

    monkeypatch.setattr("ollydbg_mcp.backends.ghidra.read_text", fake_read_text)

    status = GhidraBackend("http://127.0.0.1:8080").status()

    assert status["ok"] is False
    assert "cannot reach" in status["error"]


class FakeReaSession:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def initialize(self) -> dict[str, Any]:
        return {"ok": True}

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {"name": "open_binary"},
            {"name": "analyze_function"},
            {"name": "search_functions"},
        ]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append(name)
        return {"content": [{"type": "text", "text": '{"pseudocode":"void f(void){}"}'}]}


def test_rea_backend_resolves_tools_by_pattern() -> None:
    backend = ReaBackend(url="http://127.0.0.1:9999/mcp")
    backend._session = FakeReaSession()  # type: ignore[assignment]

    result = backend.decompile("401000")

    assert result["result"]["pseudocode"] == "void f(void){}"
    assert backend._session.calls == ["analyze_function"]  # type: ignore[attr-defined]


def test_rea_backend_rejects_unadvertised_passthrough() -> None:
    backend = ReaBackend(url="http://127.0.0.1:9999/mcp")
    backend._session = FakeReaSession()  # type: ignore[assignment]

    with pytest.raises(BackendError, match="not advertised"):
        backend.call("delete_everything")


def test_rea_backend_without_endpoint_is_reported_not_raised() -> None:
    backend = ReaBackend(url="", command=[])

    status = backend.status()

    assert status["ok"] is False
    assert "no endpoint configured" in status["error"]


def test_http_session_captures_the_mcp_session_header(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict[str, Any]] = []

    def fake_read_text(url: str, **kwargs: Any) -> tuple[str, dict[str, str]]:
        payload = kwargs.get("payload") or {}
        sent.append(payload)
        if payload.get("method") == "initialize":
            return '{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"ida"}}}', {
                "mcp-session-id": "abc123"
            }
        return "{}", {}

    monkeypatch.setattr(mcp_client, "read_text", fake_read_text)
    session = mcp_client.McpHttpSession("http://127.0.0.1:13337/mcp")

    result = session.initialize()

    assert result["ok"] is True
    assert session.session_id == "abc123"
    assert sent[0]["method"] == "initialize"
