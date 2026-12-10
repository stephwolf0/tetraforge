from __future__ import annotations

import argparse
import errno
import os
import sys
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

from .backends.base import MAX_PAGE_ITEMS, normalize_address
from .backends.registry import BackendRegistry
from .client import OllyBridgeClient
from .pe import inspect_pe
from .protocol import DEFAULT_PIPE_NAME, DEFAULT_TIMEOUT_SECONDS, positive
from .unpack import (
    dllmain_plan,
    find_entry,
    plan_unpack,
    scan_dllmain,
    scan_stub,
    verify_oep,
    vmp_plan,
)


def _register_olly_tools(mcp: FastMCP, bridge: OllyBridgeClient) -> None:
    @mcp.tool(description="Check whether the local OllyDbg bridge is reachable.")
    def olly_status() -> dict[str, Any]:
        return bridge.status()

    @mcp.tool(description="Report bridge protocol and client capability information.")
    def olly_get_capabilities() -> dict[str, Any]:
        return bridge.get_capabilities()

    @mcp.tool(description="Capture status, registers, EIP, stack and nearby disassembly.")
    def olly_snapshot(stack_size: int = 64, disasm_count: int = 8) -> dict[str, Any]:
        return bridge.snapshot(stack_size, disasm_count)

    @mcp.tool(description="Move the OllyDbg CPU/disassembly view to a specific address.")
    def olly_goto_address(address: str) -> dict[str, Any]:
        return bridge.goto_address(address)

    @mcp.tool(description="Read up to 1024 bytes of debuggee memory as hexadecimal.")
    def olly_read_memory(address: str, size: int) -> dict[str, Any]:
        return bridge.read_memory(address, size)

    @mcp.tool(description="Read up to 32 disassembly lines starting at an address.")
    def olly_read_disasm(address: str, count: int = 8) -> dict[str, Any]:
        return bridge.read_disasm(address, count)

    @mcp.tool(description="Read the current general-purpose register snapshot.")
    def olly_get_registers() -> dict[str, Any]:
        return bridge.get_registers()

    @mcp.tool(description="Read the current EIP from the active CPU thread.")
    def olly_get_eip() -> dict[str, Any]:
        return bridge.get_eip()

    @mcp.tool(description="Read the current disassembly line at EIP.")
    def olly_current_instruction() -> dict[str, Any]:
        return bridge.current_instruction()

    @mcp.tool(description="Move the CPU/disassembly view to the current EIP.")
    def olly_goto_eip() -> dict[str, Any]:
        return bridge.goto_eip()

    @mcp.tool(description="Read bytes from the current stack pointer.")
    def olly_read_stack(size: int = 64) -> dict[str, Any]:
        return bridge.read_stack(size)

    @mcp.tool(description="Treat a DWORD on the stack as a code pointer and disassemble it.")
    def olly_disasm_from_stack(offset: int = 0, count: int = 8) -> dict[str, Any]:
        return bridge.disasm_from_stack(offset, count)

    @mcp.tool(description="Write debuggee memory. Requires confirm=true.")
    def olly_write_memory(address: str, hex_bytes: str, confirm: bool = False) -> dict[str, Any]:
        return bridge.write_memory(address, hex_bytes, confirm)

    @mcp.tool(description="Look up module and memory-block information for an address.")
    def olly_lookup_address(address: str) -> dict[str, Any]:
        return bridge.lookup_address(address)

    @mcp.tool(description="List software breakpoints known to OllyDbg.")
    def olly_list_breakpoints() -> dict[str, Any]:
        return bridge.list_breakpoints()

    @mcp.tool(description="Clear all software breakpoints. Requires confirm=true.")
    def olly_clear_all_breakpoints(confirm: bool = False) -> dict[str, Any]:
        return bridge.clear_all_breakpoints(confirm)

    @mcp.tool(description="List modules known to OllyDbg.")
    def olly_list_modules() -> dict[str, Any]:
        return bridge.list_modules()

    @mcp.tool(description="List active threads known to OllyDbg.")
    def olly_list_threads() -> dict[str, Any]:
        return bridge.list_threads()

    @mcp.tool(description="Set a software breakpoint at an address.")
    def olly_set_breakpoint(address: str) -> dict[str, Any]:
        return bridge.set_breakpoint(address)

    @mcp.tool(description="Clear the software breakpoint at an address.")
    def olly_clear_breakpoint(address: str) -> dict[str, Any]:
        return bridge.clear_breakpoint(address)

    @mcp.tool(description="Set a validated hardware breakpoint at an address.")
    def olly_set_hardware_breakpoint(
        address: str,
        type: Literal["execute", "access", "write"] = "execute",
        size: Literal[1, 2, 4] = 1,
    ) -> dict[str, Any]:
        return bridge.set_hardware_breakpoint(address, type, size)

    @mcp.tool(description="Clear a hardware breakpoint by slot index 0 through 3.")
    def olly_clear_hardware_breakpoint(index: int) -> dict[str, Any]:
        return bridge.clear_hardware_breakpoint(index)

    @mcp.tool(description="List hardware breakpoints tracked by this bridge.")
    def olly_list_hardware_breakpoints() -> dict[str, Any]:
        return bridge.list_hardware_breakpoints()

    @mcp.tool(description="Set a user label at an address.")
    def olly_set_label(address: str, text: str) -> dict[str, Any]:
        return bridge.set_label(address, text)

    @mcp.tool(description="Set a user comment at an address.")
    def olly_set_comment(address: str, text: str) -> dict[str, Any]:
        return bridge.set_comment(address, text)

    @mcp.tool(description="Run the debuggee, optionally toward an address.")
    def olly_run(address: str | None = None, give_chance: bool = False) -> dict[str, Any]:
        return bridge.run(address, give_chance)

    @mcp.tool(description="Step into one instruction and wait for a new pause state.")
    def olly_step_into() -> dict[str, Any]:
        return bridge.step_into()

    @mcp.tool(description="Step over one instruction and wait for a new pause state.")
    def olly_step_over() -> dict[str, Any]:
        return bridge.step_over()

    @mcp.tool(description="Pause the debuggee.")
    def olly_pause() -> dict[str, Any]:
        return bridge.pause()

    @mcp.tool(description="Continue execution.")
    def olly_continue() -> dict[str, Any]:
        return bridge.continue_execution()

    @mcp.tool(description="Wait for OllyDbg to enter a new paused state.")
    def olly_wait_for_pause(
        timeout_seconds: float = 5.0,
        poll_interval_seconds: float = 0.05,
        after_sequence: int | None = None,
    ) -> dict[str, Any]:
        return bridge.wait_for_pause(timeout_seconds, poll_interval_seconds, after_sequence)

    @mcp.tool(description="Run toward an address and wait until EIP reaches it.")
    def olly_run_to_address(
        address: str,
        timeout_seconds: float = 5.0,
        poll_interval_seconds: float = 0.05,
    ) -> dict[str, Any]:
        return bridge.run_to_address(address, timeout_seconds, poll_interval_seconds)

    @mcp.tool(description="Wait for a module and optionally clear breakpoints explicitly.")
    def olly_prepare_session(
        module_name: str | None = None,
        timeout_seconds: float = 5.0,
        poll_interval_seconds: float = 0.1,
        clear_breakpoints: bool = False,
        confirm_clear: bool = False,
    ) -> dict[str, Any]:
        return bridge.prepare_session(
            module_name,
            timeout_seconds,
            poll_interval_seconds,
            clear_breakpoints,
            confirm_clear,
        )


def _register_backend_tools(
    mcp: FastMCP, registry: BackendRegistry, bridge: OllyBridgeClient
) -> None:
    def olly_live() -> OllyBridgeClient:
        backend = registry.backends.get("olly")
        return getattr(backend, "client", None) or bridge

    @mcp.tool(description="List every configured analyser backend with health and capabilities.")
    def rev_backends(probe: bool = False) -> dict[str, Any]:
        return registry.status(probe=probe)

    @mcp.tool(description="Open a binary in a backend that can host it. REA opens targets.")
    def rev_open(path: str, backend: str = "rea", module: str | None = None) -> dict[str, Any]:
        return registry.route("open_target", backend, path=path, module=module)

    @mcp.tool(
        description=(
            "Decompile a function by address or name. Uses IDA, then Ghidra, then REA "
            "unless a backend is named."
        )
    )
    def rev_decompile(
        address: str | None = None,
        name: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        return registry.route("decompile", backend, address=address, name=name)

    @mcp.tool(description="Disassemble at an address in the chosen or first capable backend.")
    def rev_disassemble(
        address: str,
        count: int = 32,
        backend: str | None = None,
    ) -> dict[str, Any]:
        return registry.route("disassemble", backend, address=address, count=count)

    @mcp.tool(description="Page through functions, optionally filtered by a name pattern.")
    def rev_functions(
        offset: int = 0,
        limit: int = 50,
        pattern: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        return registry.route(
            "functions", backend, offset=offset, limit=limit, pattern=pattern
        )

    @mcp.tool(description="List cross references to or from an address.")
    def rev_xrefs(
        address: str,
        direction: Literal["to", "from"] = "to",
        backend: str | None = None,
    ) -> dict[str, Any]:
        return registry.route("xrefs", backend, address=address, direction=direction)

    @mcp.tool(description="Page through strings, optionally filtered by a pattern.")
    def rev_strings(
        offset: int = 0,
        limit: int = 50,
        pattern: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        return registry.route("strings", backend, offset=offset, limit=limit, pattern=pattern)

    @mcp.tool(description="Rename a function in a database backend. Requires confirm=true.")
    def rev_rename(
        address: str,
        new_name: str,
        backend: str = "ida",
        confirm: bool = False,
    ) -> dict[str, Any]:
        return registry.route(
            "rename", backend, address=address, new_name=new_name, confirm=confirm
        )

    @mcp.tool(description="Attach a comment in a database backend. Requires confirm=true.")
    def rev_comment(
        address: str,
        text: str,
        backend: str = "ida",
        confirm: bool = False,
    ) -> dict[str, Any]:
        return registry.route("comment", backend, address=address, text=text, confirm=confirm)

    @mcp.tool(
        description=(
            "Ask every capable backend for the same function and return the results"
            " side by side for correlation."
        )
    )
    def rev_diff(address: str | None = None, name: str | None = None) -> dict[str, Any]:
        return registry.fan_out("decompile", address=address, name=name)

    @mcp.tool(description="Call any tool advertised by the REA server directly.")
    def rev_rea_call(tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        backend = registry.get("rea")
        caller = getattr(backend, "call", None)
        if caller is None:
            return {"ok": False, "error": "REA backend is not enabled"}
        return caller(tool, arguments or {})

    @mcp.tool(
        description=(
            "Scan the unpacking stub from the current EIP for POPAD followed by a direct"
            " jump, and report candidate original entry points."
        )
    )
    def olly_scan_oep(start: str | None = None, max_instructions: int = 20_000) -> dict[str, Any]:
        positive(max_instructions, "max_instructions", 20_000)
        return scan_stub(olly_live(), start, max_instructions)

    @mcp.tool(description="Scan for the OEP and return the full dump procedure.")
    def olly_unpack_plan(start: str | None = None) -> dict[str, Any]:
        return plan_unpack(olly_live(), start)

    @mcp.tool(description="Confirm EIP has reached a candidate OEP and show the code there.")
    def olly_verify_oep(address: str, count: int = 8) -> dict[str, Any]:
        return verify_oep(olly_live(), address, count)

    @mcp.tool(
        description=(
            "Breakpoint a candidate OEP, run to it, and report whether the debuggee"
            " arrived. Requires confirm=true because it changes debuggee state."
        )
    )
    def olly_run_to_oep(
        address: str,
        confirm: bool = False,
        timeout_seconds: float = 15.0,
    ) -> dict[str, Any]:
        if not confirm:
            return {
                "ok": False,
                "error": "pass confirm=true to breakpoint and run the debuggee",
            }
        client = olly_live()
        target = normalize_address(address)
        breakpoint_result = client.set_hardware_breakpoint(target, "execute", 1)
        run_result = client.run_to_address(target, timeout_seconds=timeout_seconds)
        return {
            "ok": bool(run_result.get("ok")),
            "address": target,
            "breakpoint": breakpoint_result,
            "run": run_result,
            "at_oep": bool(run_result.get("ok")),
        }

    @mcp.tool(description="Report the compiled-in limits for backend paging.")
    def rev_limits() -> dict[str, Any]:
        return {"max_page_items": MAX_PAGE_ITEMS, "address_format": "0x%08X or 0x%016X"}

    @mcp.tool(
        description=(
            "Statically inspect a PE32/PE32+ file: sections, entropy, imports and"
            " packer heuristics. Works on executables and DLLs."
        )
    )
    def pe_inspect(path: str) -> dict[str, Any]:
        return inspect_pe(path)

    @mcp.tool(
        description=(
            "Scan the DLL loader startup routine for the call carrying"
            " fdwReason=DLL_PROCESS_ATTACH and report the DllMain candidate."
        )
    )
    def olly_find_dllmain(start: str | None = None, max_instructions: int = 4000) -> dict[str, Any]:
        positive(max_instructions, "max_instructions", 20_000)
        return scan_dllmain(olly_live(), start, max_instructions)

    @mcp.tool(description="Return the DllMain discovery procedure with the best candidate.")
    def olly_dllmain_plan(start: str | None = None) -> dict[str, Any]:
        return dllmain_plan(olly_live(), start)

    @mcp.tool(
        description=(
            "Branch on the PE characteristics: OEP scan for an executable, DllMain"
            " discovery for a DLL. A VMProtect image returns the section and"
            " breakpoint plan instead of a stub scan that cannot work."
        )
    )
    def olly_find_entry(path: str | None = None, start: str | None = None) -> dict[str, Any]:
        report = inspect_pe(path) if path else None
        return find_entry(report, olly_live(), start)

    @mcp.tool(
        description=(
            "Return the VMProtect layout plan for a protected file: generated VM"
            " sections, original code sections, TLS callbacks and hardware"
            " breakpoint targets, all computed from the PE header."
        )
    )
    def olly_vmp_plan(path: str) -> dict[str, Any]:
        return vmp_plan(inspect_pe(path))


def build_server(
    client: OllyBridgeClient | None = None,
    registry: BackendRegistry | None = None,
) -> FastMCP:
    bridge = client or OllyBridgeClient()
    backends = registry if registry is not None else BackendRegistry.from_env(bridge)
    mcp = FastMCP(
        name="ollydbg-bridge",
        instructions=(
            "Connects to a localhost named-pipe bridge for controlled OllyDbg 1.10 "
            "inspection and debugging automation, and routes static analysis to IDA, "
            "Ghidra and REA when those backends are reachable. Write and bulk-clear "
            "operations require explicit confirmation arguments."
        ),
    )
    _register_olly_tools(mcp, bridge)
    _register_backend_tools(mcp, backends, bridge)
    return mcp


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the OllyDbg MCP bridge server.")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default="stdio",
        help="MCP transport to serve.",
    )
    parser.add_argument("--pipe-name", default=DEFAULT_PIPE_NAME)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument(
        "--backends",
        default=None,
        help="Comma-separated backend list, e.g. olly,ida,ghidra,rea",
    )
    return parser.parse_args()


_TRANSPORT_ERRNOS = frozenset({errno.EPIPE, errno.EINVAL, errno.ECONNRESET})


def _raised_by_stdio_transport(exc: BaseException) -> bool:
    """True when the exception was thrown inside the MCP stdio transport."""
    tb = exc.__traceback__
    while tb is not None:
        filename = tb.tb_frame.f_code.co_filename.replace("\\", "/")
        if filename.endswith("mcp/server/stdio.py"):
            return True
        tb = tb.tb_next
    return False


def _is_transport_teardown(exc: BaseException) -> bool:
    """True when a failure is the peer closing the pipe, not a server fault.

    The stdio writer raises when the client goes away mid-write: anyio reports
    BrokenResourceError, a raw pipe write reports OSError with EPIPE, and
    Windows reports EINVAL for a write to a pipe whose read end is gone. anyio
    wraps those in an ExceptionGroup, which escapes FastMCP.run and exits the
    process with status 1 — the host then reports the server as crashed and
    marks it failed for the rest of the session. A disconnect is not a crash,
    so it exits 0 instead. OSErrors count only when the traceback shows the
    stdio transport, so a real failure keeps its traceback and status 1.
    """
    from anyio import BrokenResourceError, ClosedResourceError

    if isinstance(exc, (BrokenResourceError, ClosedResourceError)):
        return True
    if isinstance(exc, OSError) and exc.errno in _TRANSPORT_ERRNOS:
        return _raised_by_stdio_transport(exc)
    children = getattr(exc, "exceptions", None)
    if children is not None:
        return all(_is_transport_teardown(child) for child in children)
    return False


def _serve_stdio(mcp: FastMCP) -> None:
    """Serve stdio and guarantee the process ends when the pipe does.

    FastMCP.run does not own the end of the transport: it hands the write
    stream to Server.run and leaves the stdio task group joining its writer.
    anyio memory streams are reference counted across clones, so a request that
    is still in flight when stdin hits EOF can leave that writer parked on a
    send side that still has a live clone. The task group then joins forever:
    the client closes the pipe, the process stays alive, and the client reports
    a hung or killed server.

    A stdio server's lifetime is exactly the pipe's, so the transport runs on a
    worker thread and the main thread exits as soon as the session ends. The
    worker gets a short grace period to flush the last response first.
    """
    import threading

    import anyio
    from mcp.server.stdio import stdio_server

    server = mcp._mcp_server
    finished = threading.Event()
    failure: list[BaseException] = []

    async def serve() -> None:
        async with stdio_server() as (read_stream, write_stream):
            try:
                await server.run(
                    read_stream,
                    write_stream,
                    server.create_initialization_options(),
                )
            finally:
                # Signal before leaving the transport context: exiting it joins
                # the writer task, which is the call that can block forever.
                finished.set()
                with anyio.CancelScope(shield=True):
                    await write_stream.aclose()
                    await read_stream.aclose()

    def worker() -> None:
        try:
            anyio.run(serve)
        except BaseException as exc:
            failure.append(exc)
        finally:
            finished.set()

    thread = threading.Thread(target=worker, name="mcp-stdio", daemon=True)
    thread.start()
    finished.wait()
    thread.join(0.5)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            # the transport owns and may already have closed the wrapper
            pass

    if failure and not _is_transport_teardown(failure[0]):
        raise failure[0]
    # The stdin reader can still be parked in a worker thread that the closed
    # pipe will never wake. A normal interpreter shutdown joins those threads
    # and hangs, so the stdio process ends here instead.
    os._exit(0)


def main() -> None:
    args = parse_args()
    positive(args.timeout, "timeout", 300)
    if args.backends:
        os.environ["OLLYDBG_MCP_BACKENDS"] = args.backends
    client = OllyBridgeClient(pipe_name=args.pipe_name, timeout_seconds=args.timeout)
    server = build_server(client)
    try:
        if args.transport == "stdio":
            _serve_stdio(server)
        else:
            server.run(args.transport)
    except KeyboardInterrupt:
        raise
    except BaseException as exc:
        if not _is_transport_teardown(exc):
            raise
        sys.exit(0)


if __name__ == "__main__":
    main()
