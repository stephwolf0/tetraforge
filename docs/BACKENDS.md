# Backends

TetraForge drives several analysers from one tool surface. Each adapter is a
small class with a fixed contract, so adding an engine never touches the routing
logic or the MCP layer.

## Contract

`ollydbg_mcp/backends/base.py` defines `Backend`:

| Member | Meaning |
|---|---|
| `name` | short identifier used by `backend=` arguments |
| `label` | human-readable name shown in `rev_backends` |
| `transport` | `named-pipe`, `http-mcp`, `http-rest`, `mcp` |
| `endpoint()` | the pipe path, URL or launch command currently in use |
| `capabilities()` | which operations this adapter really implements |
| `status()` | health probe; returns `{"ok": bool, ...}` and never raises |
| `open_target(path)` | bind a file to the engine when it supports that |
| `functions(offset, limit, pattern)` | bounded function paging |
| `decompile(address, name)` | pseudocode for a function |
| `disassemble(address, count)` | disassembly listing |
| `xrefs(address, direction)` | incoming or outgoing references |
| `strings(offset, limit, pattern)` | bounded string paging |
| `rename(address, new_name, confirm)` | guarded database write |
| `comment(address, text, confirm)` | guarded database write |

An adapter that cannot perform an operation raises `UnsupportedOperation`. It
never returns an empty payload, because an empty payload is indistinguishable
from a real negative result.

## Routing

`BackendRegistry.route(operation, prefer, **arguments)` walks candidates in a
fixed order and returns the first real answer together with every attempt:

```json
{
  "ok": true,
  "backend": "ida",
  "result": { "...": "..." },
  "attempts": [{ "backend": "ghidra", "error": "cannot reach http://127.0.0.1:8080" }]
}
```

- `prefer` names one backend; a named backend is tried alone.
- Without `prefer`, the static order is `ida`, `ghidra`, `rea`, `olly`.
- A backend whose `capabilities()` reports `false` for the operation is skipped
  without a network call.

`fan_out(operation, ...)` is the correlation path: every capable backend is
asked, and successes and failures come back side by side. `rev_diff` uses it to
decompile one function everywhere.

## Adapters

### Olly (`olly`)

Talks to the native plugin over `\\.\pipe\OllyBridge110`. This is the only
adapter with `live_state: true`: registers, memory, breakpoints, stepping and
pause sequencing only exist here.

`open_target` is unsupported on purpose. Launching a debuggee belongs to
`start_olly_bridge.ps1 -TargetExe` or the OllyDbg File menu, not to a pipe
command.

### IDA (`ida`)

Reuses [mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) over HTTP
MCP. The adapter opens a session, reads `tools/list` once and resolves each
operation against the tools the server actually advertises. Tool names move
between IDA-MCP releases, so every operation carries an ordered candidate list
and a missing tool degrades to the previous spelling instead of a hard failure.

Point it elsewhere with `IDA_MCP_URL`. The adapter attaches to an IDA instance
that already has the database open; it does not launch IDA.

### Ghidra (`ghidra`)

Talks to a running GhidraMCP plugin. Forks disagree about path spellings and
response shapes, so every operation tries a candidate list and the response is
normalised once: JSON if it parses, plain text otherwise.

Point it elsewhere with `GHIDRA_MCP_URL`. Multi-program variants that scope work
by project use the same endpoints.

### REA (`rea`)

Attaches to a REA MCP server as a peer rather than pretending to be one. The
adapter reads `tools/list` and resolves operations by exact name first, then by
substring, so `analyze_function`, `decompile_function` and engine-specific
spellings all work.

Connection resolution:

1. `REA_MCP_URL` → streamable HTTP
2. `REA_MCP_COMMAND` → stdio subprocess, split on whitespace
3. `rea` on `PATH` → stdio
4. `npx -y rea-agents` → stdio

Nothing is spawned until a REA operation is actually called. `rev_backends`
reports whether a session is attached without starting one, unless `probe=true`
is passed.

`rev_rea_call(tool, arguments)` is a passthrough for anything this adapter does
not model, guarded by the advertised tool list.

## MCP transport details

`ollydbg_mcp/backends/mcp_client.py` implements just enough of the protocol:

- `initialize` with `2024-11-05`, then `notifications/initialized`
- `Mcp-Session-Id` capture and replay for streamable HTTP
- server-sent-event payload extraction when the response is an event stream
- newline-delimited JSON over a spawned process for stdio
- bounded message size and deadline-bound reads in both directions

Responses are decoded once by `_unwrap`: `content[].text` is parsed as JSON when
possible, `structuredContent` is passed through, and `isError` raises.

## Limits

- HTTP responses are capped at 8 MiB
- MCP messages are capped at 8 MiB
- page size is capped at 200 items
- string and function pages cap the offset at one million
- address formatting is `0x%08X` under 4 GiB and `0x%016X` above it, so the same
  address compares equal across every backend

## Adding a backend

1. Subclass `Backend` in `ollydbg_mcp/backends/<name>.py`.
2. Declare only the capabilities you actually implement.
3. Write `status()` so it returns `{"ok": false, "error": ...}` instead of raising.
4. Register the factory in `FACTORIES` in `registry.py`.
5. Add the name to `DEFAULT_ORDER` and document the environment variable.
