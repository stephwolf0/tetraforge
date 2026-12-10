from __future__ import annotations

import builtins
import errno

import pytest
from anyio import BrokenResourceError, ClosedResourceError

from ollydbg_mcp.server import _is_transport_teardown, _raised_by_stdio_transport

ExceptionGroup_ = getattr(builtins, "ExceptionGroup", None)


def _raise_from(filename: str, exc: BaseException) -> BaseException:
    """Raise inside a synthetic frame so the traceback carries a real filename."""
    namespace: dict[str, object] = {"exc": exc}
    code = compile("raise exc", filename, "exec")
    try:
        exec(code, namespace)  # noqa: S102 - deliberate traceback construction
    except BaseException as raised:
        return raised
    raise AssertionError("exec did not raise")


def test_broken_resource_is_a_teardown() -> None:
    assert _is_transport_teardown(BrokenResourceError())
    assert _is_transport_teardown(ClosedResourceError())


@pytest.mark.skipif(ExceptionGroup_ is None, reason="ExceptionGroup needs Python 3.11+")
def test_exception_group_of_teardowns_is_a_teardown() -> None:
    assert ExceptionGroup_ is not None
    group = ExceptionGroup_("transport", [BrokenResourceError(), ClosedResourceError()])
    assert _is_transport_teardown(group)


@pytest.mark.skipif(ExceptionGroup_ is None, reason="ExceptionGroup needs Python 3.11+")
def test_exception_group_with_a_real_fault_is_not_a_teardown() -> None:
    assert ExceptionGroup_ is not None
    group = ExceptionGroup_("transport", [BrokenResourceError(), ValueError("bug")])
    assert not _is_transport_teardown(group)


def test_unrelated_failure_is_not_a_teardown() -> None:
    assert not _is_transport_teardown(ValueError("bug"))
    assert not _is_transport_teardown(OSError(errno.ENOENT, "missing"))


@pytest.mark.parametrize("code", [errno.EPIPE, errno.EINVAL, errno.ECONNRESET])
def test_pipe_errors_raised_inside_the_transport_are_teardowns(code: int) -> None:
    exc = _raise_from("C:/repo/.venv/Lib/site-packages/mcp/server/stdio.py", OSError(code, "pipe"))
    assert _raised_by_stdio_transport(exc)
    assert _is_transport_teardown(exc)


def test_pipe_error_raised_elsewhere_is_not_a_teardown() -> None:
    exc = _raise_from("C:/repo/ollydbg_mcp/server.py", OSError(errno.EPIPE, "pipe"))
    assert not _raised_by_stdio_transport(exc)
    assert not _is_transport_teardown(exc)
