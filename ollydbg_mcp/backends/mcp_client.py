"""Minimal MCP 2024-11-05 clients: streamable HTTP and stdio.

Both clients speak just enough of the protocol to run ``initialize`` once and
then marshal ``tools/list`` and ``tools/call``. That is all a backend adapter
needs, and keeping the surface small keeps the failure modes obvious.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from typing import Any

from .base import BackendError
from .http import read_text

PROTOCOL_VERSION = "2024-11-05"
CLIENT_NAME = "ollydbg-mcp"
CLIENT_VERSION = "0.3.0"
MAX_MESSAGE_BYTES = 8 * 1024 * 1024


def _rpc_error(message: dict[str, Any]) -> BackendError:
    error = message.get("error") or {}
    detail = error.get("message") if isinstance(error, dict) else str(error)
    code = error.get("code") if isinstance(error, dict) else None
    return BackendError(f"MCP error {code}: {detail or 'unknown failure'}")


class McpHttpSession:
    """MCP over streamable HTTP, as served by ida-pro-mcp and rea-agents."""

    def __init__(self, url: str, timeout: float = 20.0) -> None:
        self.url = url
        self.timeout = timeout
        self.session_id: str | None = None
        self._counter = 0
        self._lock = threading.Lock()
        self._initialized = False

    def _headers(self) -> dict[str, str]:
        headers = {"MCP-Protocol-Version": PROTOCOL_VERSION}
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        return headers

    def _post(self, message: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
        body, headers = read_text(
            self.url,
            method="POST",
            payload=message,
            headers=self._headers(),
            timeout=self.timeout,
        )
        if not body.strip():
            return {}, headers
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            raise BackendError(f"MCP response was not JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise BackendError("MCP response must be a JSON object")
        return parsed, headers

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        try:
            self._post(message)
        except BackendError:
            # Notifications are advisory; a server that rejects the
            # acknowledgement still accepts tool calls.
            pass

    def initialize(self) -> dict[str, Any]:
        with self._lock:
            if self._initialized:
                return {"ok": True, "url": self.url, "reused": True}
            self._counter += 1
            request = {
                "jsonrpc": "2.0",
                "id": self._counter,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": CLIENT_NAME, "version": CLIENT_VERSION},
                },
            }
            response, headers = self._post(request)
            self.session_id = headers.get("mcp-session-id") or self.session_id
            self._notify("notifications/initialized")
            self._initialized = True
            return {
                "ok": True,
                "url": self.url,
                "session_id": self.session_id,
                "server": response.get("result", {}).get("serverInfo"),
            }

    def _call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._initialized:
            self.initialize()
        with self._lock:
            self._counter += 1
            request = {
                "jsonrpc": "2.0",
                "id": self._counter,
                "method": method,
                "params": params,
            }
            response, headers = self._post(request)
            if not self.session_id:
                self.session_id = headers.get("mcp-session-id")
        if "error" in response:
            raise _rpc_error(response)
        result = response.get("result")
        if not isinstance(result, dict):
            raise BackendError(f"MCP method {method} returned no result object")
        return result

    def list_tools(self) -> list[dict[str, Any]]:
        result = self._call("tools/list", {})
        tools = result.get("tools")
        return [tool for tool in tools or [] if isinstance(tool, dict)]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        result = self._call("tools/call", {"name": name, "arguments": arguments or {}})
        return result

    def close(self) -> None:
        self._initialized = False
        self.session_id = None


class McpStdioSession:
    """MCP over a spawned child process using newline-delimited JSON."""

    def __init__(
        self,
        command: list[str],
        timeout: float = 60.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> None:
        if not command:
            raise ValueError("command must not be empty")
        self.command = command
        self.timeout = timeout
        self.env = env
        self.cwd = cwd
        self._process: subprocess.Popen[bytes] | None = None
        self._messages: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._counter = 0
        self._lock = threading.Lock()
        self._initialized = False

    def _reader(self, process: subprocess.Popen[bytes]) -> None:
        assert process.stdout is not None
        try:
            while True:
                line = process.stdout.readline(MAX_MESSAGE_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_MESSAGE_BYTES:
                    self._messages.put({"error": {"message": "oversized MCP message"}})
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    message = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(message, dict):
                    self._messages.put(message)
        finally:
            self._messages.put(None)

    def start(self) -> None:
        if self._process is not None and self._process.poll() is None:
            return
        process_env = os.environ.copy()
        if self.env:
            process_env.update(self.env)
        try:
            self._process = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=process_env,
                cwd=self.cwd,
                bufsize=0,
            )
        except OSError as exc:
            raise BackendError(f"cannot start {self.command[0]}: {exc}") from exc
        threading.Thread(
            target=self._reader, args=(self._process,), name="mcp-stdio-reader", daemon=True
        ).start()

    def _send(self, message: dict[str, Any]) -> None:
        process = self._process
        if process is None or process.stdin is None or process.poll() is not None:
            raise BackendError("MCP subprocess is not running")
        payload = json.dumps(message).encode("utf-8") + b"\n"
        try:
            process.stdin.write(payload)
            process.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise BackendError(f"MCP subprocess pipe closed: {exc}") from exc

    def _receive(self, request_id: int, deadline: float) -> dict[str, Any]:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BackendError("timed out waiting for the MCP subprocess")
            try:
                message = self._messages.get(timeout=remaining)
            except queue.Empty as exc:
                raise BackendError("timed out waiting for the MCP subprocess") from exc
            if message is None:
                raise BackendError("MCP subprocess exited")
            if message.get("id") != request_id:
                continue
            if "error" in message:
                raise _rpc_error(message)
            return message

    def _call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.start()
        with self._lock:
            self._counter += 1
            request_id = self._counter
            self._send(
                {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
            )
            message = self._receive(request_id, time.monotonic() + self.timeout)
        result = message.get("result")
        if not isinstance(result, dict):
            raise BackendError(f"MCP method {method} returned no result object")
        return result

    def initialize(self) -> dict[str, Any]:
        if self._initialized:
            return {"ok": True, "reused": True}
        result = self._call(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": CLIENT_NAME, "version": CLIENT_VERSION},
            },
        )
        try:
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except BackendError:
            pass
        self._initialized = True
        return {"ok": True, "server": result.get("serverInfo")}

    def list_tools(self) -> list[dict[str, Any]]:
        self.initialize()
        result = self._call("tools/list", {})
        tools = result.get("tools")
        return [tool for tool in tools or [] if isinstance(tool, dict)]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        self.initialize()
        return self._call("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self) -> None:
        process = self._process
        self._process = None
        self._initialized = False
        if process is None:
            return
        try:
            if process.stdin is not None:
                process.stdin.close()
        except OSError:
            pass
        if process.poll() is None:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.terminate()
