---
name: tetraforge
description: One bench for OllyDbg, IDA, Ghidra and REA through the ollydbg-mcp / TetraForge MCP server. Use when a task needs live OllyDbg 1.10 debugging, an original entry point (OEP) for a packed executable, DllMain discovery inside a packed DLL, VMProtect layout analysis, static packer identification from a PE image, or one function decompiled by IDA, Ghidra and REA side by side.
---

# TetraForge — OllyDbg + IDA + Ghidra + REA on one bench

**Unpack it. Find the entry. Compare every engine.**

One MCP server over four engines. `olly_*` is the live debugger, `rev_*` routes
across the static engines, `pe_*` is file-level inspection that needs no session
at all. This skill covers how to stand each engine up, how to drive them through
one tool surface, and how to unpack an executable or a DLL and find the entry
point.

- Server: the `TetraForge` package in the `ollydbg-mcp` repository
- Console scripts: `TetraForge`, `ollydbg-mcp`
- Python import package: `ollydbg_mcp`

## Pick the entry point first

| The task is about | Start with |
|---|---|
| Is this file packed? | `pe_inspect(path)` |
| Where does the real code start? | `olly_scan_oep()` then `olly_unpack_plan()` |
| VMProtect, or the scan found nothing | `olly_vmp_plan(path)` |
| A DLL, not an exe | `olly_find_dllmain()` or `olly_find_entry(path)` |
| Decompiled logic | `rev_decompile(address=...)` |
| "Do all engines agree?" | `rev_diff(address=...)` |
| Live registers, memory, stepping | `olly_snapshot()` and friends |
| Is a backend even alive? | `rev_backends(probe=false)` |
| Which engine answered? | every `rev_*` result carries `backend` and `attempts` |

Do not open two tools to answer one question. `rev_backends` names what is
reachable; everything else routes automatically and falls back with a visible
attempt record.

---

## 1. Install the server

```powershell
cd C:\path\to\ollydbg-mcp
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

Or install the wheel directly:

```powershell
python -m pip install .\dist\TetraForge-0.3.0-py3-none-any.whl
```

Run it:

```powershell
TetraForge --transport stdio
TetraForge --transport stdio --backends olly,ida
```

`--backends` narrows the session. Without it every adapter is enabled and
degrades on its own.

Environment:

```powershell
$env:OLLYDBG_PIPE_NAME         = '\\.\pipe\OllyBridge110'
$env:OLLYDBG_TIMEOUT_SECONDS   = '5'
$env:OLLYDBG_MCP_BACKENDS      = 'olly,ida,ghidra,rea'
$env:IDA_MCP_URL               = 'http://127.0.0.1:13337/mcp'
$env:GHIDRA_MCP_URL            = 'http://127.0.0.1:8080'
$env:REA_MCP_URL               = 'http://127.0.0.1:8765/mcp'
$env:REA_MCP_COMMAND           = 'npx -y rea-agents'
```

Client config for an MCP client that takes a command:

```json
{
  "mcpServers": {
    "TetraForge": {
      "command": "TetraForge",
      "args": ["--transport", "stdio"]
    }
  }
}
```

---

## 2. OllyDbg 1.10 — the live backend

OllyDbg is reached through a native plugin that owns a named pipe. The pipe is
the only place with live registers, memory, breakpoints and stepping.

### Build the plugin

1. Install a 32-bit **Visual Studio Native Tools** prompt. The plugin is C89 x86
   and will not build from a 64-bit-only environment.
2. Get the genuine OllyDbg 1.10 SDK (`Plugin.h`). The repo's `plugin_stub` shim is
   test-only and the build script refuses it on purpose.
3. Build:

```powershell
.\plugin_stub\build_plugin.ps1 `
  -SdkDir 'C:\Path\To\OllyDbg110SDK' `
  -OutputDir '.\build\native'
```

The script compiles with `/J`, treats warnings as errors, links `Kernel32`,
`User32` and `Advapi32`, verifies the image is 32-bit x86 and verifies all nine
OllyDbg callback exports. Output: `build\native\OllyBridge110.dll`.

### Install and launch

1. Copy `OllyBridge110.dll` into OllyDbg's plugin directory
   (`C:\path\to\odbg110\Plugins`). Create `Plugins` if it does not exist.
2. Point `ollydbg.ini` at it, or let the launcher script do it:

```powershell
powershell -ExecutionPolicy Bypass -File .\start_olly_bridge.ps1 `
  -OllyDir 'C:\Users\DOMAINE\Desktop\odbg110' `
  -PluginDir 'C:\Users\DOMAINE\Desktop\odbg110\Plugins' `
  -TargetExe 'C:\samples\packed.exe' `
  -RestartOlly
```

The script validates paths, backs up `ollydbg.ini` before editing it, and never
terminates an existing OllyDbg unless `-RestartOlly` is supplied. Add
`-EnableNativeMutations` to allow writes, breakpoint changes, labels and
comments. Add `-SkipServer` to launch only the debugger.

### Trust boundary

The plugin blocks memory writes, breakpoint changes, labels and comments unless
OllyDbg was started with `OLLYBRIDGE_ALLOW_MUTATIONS=1`. The launcher forces `0`
by default. The pipe rejects remote clients and applies an owner-only access
rule. MCP-side `confirm=true` is a second, separate layer, not a substitute for
the native gate.

### What you can do live

```text
olly_status()                     olly_get_capabilities()
olly_snapshot()                   olly_lookup_address(addr)
olly_get_registers()              olly_get_eip()
olly_read_memory(addr, size)      olly_read_disasm(addr, count)
olly_read_stack(size)             olly_disasm_from_stack(offset, count)
olly_list_modules()               olly_list_threads()
olly_set_breakpoint(addr)         olly_set_hardware_breakpoint(...)
olly_list_breakpoints()           olly_clear_all_breakpoints(confirm=true)
olly_run(addr=None)               olly_continue()
olly_step_into()                  olly_step_over()
olly_pause()                      olly_wait_for_pause(...)
olly_run_to_address(addr, ...)    olly_prepare_session(...)
olly_write_memory(addr, hex, confirm=true)
olly_set_label(addr, text)        olly_set_comment(addr, text)
```

---

## 3. IDA Pro MCP

IDA is reached over HTTP MCP. The adapter attaches to an IDA instance that
already has the database open; it never launches IDA.

### Stand it up

1. Install the IDA MCP plugin ([mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)):

```powershell
python -m pip install ida-pro-mcp
ida-pro-mcp --install
```

2. Restart IDA. Open the target database.
3. Start the MCP server from IDA's Plugins menu (`MCP`, then start) or via the
   plugin's IDAPython entry point. The server listens on
   `http://127.0.0.1:13337/mcp`.
4. Point the adapter at it if it is elsewhere:

```powershell
$env:IDA_MCP_URL = 'http://127.0.0.1:13337/mcp'
```

5. Confirm:

```text
rev_backends(probe=false)
```

`ida` should report `ok: true` with a tool count. If it reports a missing tool,
the adapter degrades to the previous spelling instead of failing; tool names move
between IDA-MCP releases, which is why each operation carries an ordered
candidate list.

### What it adds

Decompilation, disassembly, xrefs, strings, renaming, comments, function search.
Writes require `confirm=true`.

---

## 4. Ghidra MCP

Ghidra is reached over HTTP REST through the GhidraMCP plugin. The adapter
attaches to a running CodeBrowser with a program loaded.

### Stand it up

1. Install the GhidraMCP extension ([LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP)). Unzip the release and copy the extension into
   your Ghidra installation, or use **File → Install Extensions** and point it at
   the zip.
2. Restart Ghidra. Open the target in CodeBrowser.
3. Enable the plugin in **File → Configure → GhidraMCP**, then start its server
   (Tools menu, or it auto-starts depending on the fork). The default bridge
   listens on `http://127.0.0.1:8080`.
4. Some forks need the Python bridge launched separately:

```powershell
python .\bridge_mcp_ghidra.py
```

5. Point the adapter at it:

```powershell
$env:GHIDRA_MCP_URL = 'http://127.0.0.1:8080'
```

6. Confirm with `rev_backends(probe=false)`.

Endpoints the adapter tries, in order, so a fork that spells a path differently
still works:

| Operation | Candidate paths |
|---|---|
| functions | `/methods`, `/list_methods` |
| decompile | `/decompile`, `/decompile_function` |
| disassemble | `/disassemble`, `/disassemble_function` |
| xrefs | `/xrefs_to`, `/get_xrefs_to` |
| strings | `/strings`, `/get_strings` |
| search | `/searchFunctions`, `/search_functions` |
| rename | `/renameFunction`, `/rename_function` |
| comment | `/set_decomment`, `/set_comment` |

Responses are normalised once: JSON if it parses, plain text otherwise.

---

## 5. REA

REA is attached as a peer, not impersonated. The adapter reads `tools/list` and
resolves operations by exact name first, then by substring, so
`analyze_function`, `decompile_function` and engine-specific spellings all work.

Connection resolution, in order:

1. `REA_MCP_URL` → streamable HTTP
2. `REA_MCP_COMMAND` → stdio subprocess, split on whitespace
3. `rea` on `PATH` → stdio
4. `npx -y rea-agents` → stdio

Nothing is spawned until a REA operation is actually called. `rev_backends`
reports whether a session is attached without starting one, unless `probe=true`
is passed.

`rev_rea_call(tool, arguments)` is a passthrough for anything the adapter does
not model, guarded by the advertised tool list. An unadvertised name is refused
rather than forwarded.

---

## 6. Routing and correlation

Fixed order: `ida` → `ghidra` → `rea` → `olly`.

```text
rev_backends(probe=false)                 health, transport, endpoint, capabilities
rev_decompile(address=..., backend=None)  routed decompile
rev_disassemble(address, count)           routed disassembly
rev_functions(offset, limit, pattern)     bounded function paging
rev_strings(offset, limit, pattern)       bounded string paging
rev_xrefs(address, direction)             "to" or "from"
rev_diff(address)                         every capable backend, side by side
rev_rename(address, new_name, confirm=true)
rev_comment(address, text, confirm=true)
rev_rea_call(tool, arguments)
```

Rules the routing follows:

- A named `backend=` is tried alone.
- `capabilities()` false is skipped without a network call.
- A backend that cannot perform an operation raises instead of returning an empty
  payload, because an empty payload is indistinguishable from a real negative.
- Failures and successes come back together in `attempts`.

Limits: HTTP responses 8 MiB, MCP messages 8 MiB, page size 200, offset cap one
million. Addresses format as `0x%08X` under 4 GiB and `0x%016X` above, so the
same address compares equal across every engine.

---

## 7. Unpacking a packed executable

Packing compresses an image and ships the decompression stub inside the same
file. Unpacking means finding the moment the stub hands control back, then
dumping that code.

1. `pe_inspect(path)` — sections, entropy, imports, entry section, packer hints.
2. Open the target in OllyDbg and stop inside the stub. If it is running, pause.
3. You are in the stub when the first instructions are `PUSHAD`, a `CALL`/`POP`
   pair, or a loop building an import table.
4. `olly_scan_oep()` — bounded scan for `POPAD` (or `POPA`) followed by a direct
   jump. Each hit reports the `POPAD` address, the jump address, the jump text and
   the target.
5. `olly_unpack_plan()` — candidates plus the dump procedure.
6. `olly_run_to_oep(oep, confirm=true)` — hardware execute breakpoint and run.
7. `olly_verify_oep(oep)` — confirm `at_oep` and inspect the code.
8. Dump with OllyDump, fix the IAT with Scylla.
9. `rev_diff(oep)` — correlate the dumped image across every engine.

Rules that keep the result honest:

- `POPAD` + `PUSH`/`RET` returns `oep: null`. The target is computed, not encoded.
  Step through it.
- Register-indirect jumps never produce a guessed target.
- `truncated: true` means the instruction budget ran out. Scan again from a lower
  `start=` or raise `max_instructions`.
- If the breakpoint never hits, the candidate was a decoy. Resume the scan from
  the jump target.

### The dump

1. Leave `EIP` at the OEP.
2. `Plugins → OllyDump → Dump debugged process`.
3. Dump with import rebuilding unchecked first.
4. Run Scylla (or OllyDump's rebuild) and fix the IAT.
5. Save as `<name>_unpacked.exe`.
6. Reopen the dump in IDA, Ghidra or REA and correlate.

---

## 8. Unpacking a packed DLL and finding DllMain

A DLL has no `main`. The loader calls the startup routine with
`(hinst, fdwReason, reserved)` and that routine calls `DllMain`.

The anchor is `DLL_PROCESS_ATTACH` (`1`): inside the startup window, the first
direct call preceded by a pushed `1` is the `DllMain` call.

```text
olly_find_dllmain()      call site, pushed argument, direct target, prologue
olly_dllmain_plan()      best candidate plus how to land on it
olly_find_entry(path)    branches on the PE: kind "dll" or "exe"
```

- `dllmain: null` means an indirect call. Step into it (`F7`). Never invent an
  address.
- Arguments on the stack at the call are `hinst`, `fdwReason`, `reserved`.
- In a packed DLL the stub's tail jump lands on the startup routine, not on
  `DllMain`. Dump at that handoff, then re-run the scan on the unpacked image to
  confirm the call survived the dump.
- A hand-written DLL may export `DllMain` directly or use a different CRT. Pass
  `start=` with the startup address and raise `max_instructions` if the window
  is short.

---

## 9. VMProtect images

A VMProtect stub has no `POPAD`/`JMP` tail. `olly_scan_oep` returning nothing is
correct, not a failure to retry harder.

1. `pe_inspect(path)` — look at `section_families` and `tls_callbacks`.
2. `olly_vmp_plan(path)` — generated VM sections, original code sections, TLS
   callbacks, and up to four hardware execute breakpoint targets.
3. Breakpoint every TLS callback. VM code can run before the entry point.
4. Hardware execute breakpoint on each original code section, then run.
5. Take the first stop that is not inside a VM section and confirm it with
   `olly_lookup_address`.
6. Dump, then rebuild the IAT with Scylla. The loader built it at runtime, so the
   file's import directory does not describe it.
7. `olly_find_entry(path)` does steps 1 and 2 and returns `strategy: "vmp"` by
   itself when the stub scan comes back empty.

Facts that change decisions:

- The protector appends an index to a configurable base name, so `.vmp0` is
  fixups, `.vmp1` is resources, `.vmp2` is the VM code, and the entry point is
  rewritten into the last generated section. `entry_section` names the protector,
  never the original code.
- The project template also randomises the base to `.` plus three alphanumerics.
  Treat a generated family of two or more sections, not the literal `.vmp` string,
  as the evidence.
- Entropy near 8 is normal: LZMA level 9, 16 MiB dictionary.
- A `POPAD` decoded inside a VM section is VM bytecode that happens to look like
  one. Not a stub tail.
- CRC tables cover the non-writable sections and the loader. Patching anywhere in
  those ranges fails at runtime after an otherwise good dump.

---

## 10. PE inspection

`pe_inspect` parses the image directly, with no debugger and no signature
database:

- machine, image base, subsystem, DLL flag, characteristics
- section table with per-section entropy over a bounded sample
- entry point, entry VA, entry section, high-entropy sections
- `section_families` — generated sections grouped by base and numbered suffix
- `tls_callbacks` — callbacks that run before the entry point
- `overlay_size` — data past the last section
- import directory with DLL name and function list
- packer hints with confidence: `section-name`, `section-family`,
  `import-footprint`, `entropy`, `entry-placement`, `section-flags`,
  `tls-callbacks`

`likely_packed` turns true only on high-confidence evidence. An empty hint list
does not prove the image is clean; it means this static pass found nothing.

---

## 11. Safety defaults

Operations that can destroy debugger state require explicit confirmation:

```text
olly_write_memory(..., confirm=true)
olly_clear_all_breakpoints(confirm=true)
olly_prepare_session(clear_breakpoints=true, confirm_clear=true)
olly_run_to_oep(..., confirm=true)
rev_rename(..., confirm=true)
rev_comment(..., confirm=true)
```

The native plugin keeps its own gate independently, so a same-user process
holding the pipe still cannot write unless mutation was enabled at launch.

---

## 12. Reporting

State per claim whether it is observed, inferred or unknown:

- observations carry an address and the instruction or section that produced it
- inferences name the heuristic (`import-footprint`, `entropy`, `popad+jmp`,
  `section-family`)
- unknowns stay unknown: indirect jumps, truncation, unreachable backends

Never present a packer name as certainty from one hint. `.vmp0` in the section
table is strong; a high-entropy section alone is not a packer.

---

## 13. Verification

```powershell
python -m pytest -q          # 132 tests
python -m ruff check .       # clean
python -c "import asyncio; from ollydbg_mcp.server import build_server; \
print(len(asyncio.run(build_server().list_tools())))"     # 54
```

Runtime smoke against a real OllyDbg installation:

```powershell
.\integration\run_runtime_smoke.ps1 `
  -OllyDir 'C:\path\to\odbg110' `
  -PluginDir 'C:\path\to\odbg110\Plugins' `
  -SdkDir 'C:\Path\To\OllyDbg110SDK' `
  -RestartOlly
```

Report lands at `build/runtime-smoke/olly_smoke_report.json`. The default run is
read-only; `-AllowMutations` and `-AllowExecution` are separate opt-ins.
