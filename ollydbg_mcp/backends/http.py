"""Bounded HTTP transport shared by the IDA, Ghidra and REA backends.

Only the standard library is used. Every response is size-capped so a wedged
or hostile local service cannot exhaust the MCP server's memory.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlencode

from .base import BackendError

MAX_RESPONSE_BYTES = 8 * 1024 * 1024
DEFAULT_HTTP_TIMEOUT_SECONDS = 10.0


def _decode_body(raw: bytes, content_type: str) -> str:
    if len(raw) > MAX_RESPONSE_BYTES:
        raise BackendError("response exceeds the supported size limit")
    text = raw.decode("utf-8", errors="replace")
    if "text/event-stream" in content_type:
        return _decode_sse(text)
    return text


def _decode_sse(text: str) -> str:
    """Collapse a server-sent-event stream into its last JSON ``data:`` payload."""
    payloads: list[str] = []
    for line in text.splitlines():
        if line.startswith("data:"):
            payloads.append(line[5:].strip())
    if not payloads:
        raise BackendError("event stream did not contain a data payload")
    for candidate in reversed(payloads):
        if candidate and candidate != "[DONE]":
            return candidate
    raise BackendError("event stream did not contain a usable data payload")


def read_text(
    url: str,
    *,
    method: str = "GET",
    payload: Any = None,
    form: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
) -> tuple[str, dict[str, str]]:
    """Perform one bounded HTTP request and return ``(body, headers)``."""
    body: bytes | None = None
    request_headers = {"Accept": "application/json, text/event-stream", **(headers or {})}

    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    elif form is not None:
        body = urlencode(form).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

    request = urllib.request.Request(url, data=body, method=method, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise BackendError("response exceeds the supported size limit")
            response_headers = {key.lower(): value for key, value in response.headers.items()}
            content_type = response_headers.get("content-type", "")
            return _decode_body(raw, content_type), response_headers
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", errors="replace").strip()
        raise BackendError(f"HTTP {exc.code} from {url}: {detail or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise BackendError(f"cannot reach {url}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise BackendError(f"timed out talking to {url}") from exc


def read_json(
    url: str,
    *,
    method: str = "GET",
    payload: Any = None,
    form: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
) -> Any:
    body, _headers = read_text(
        url,
        method=method,
        payload=payload,
        form=form,
        headers=headers,
        timeout=timeout,
    )
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise BackendError(f"response from {url} was not JSON: {exc}") from exc
