<p align="center">
  <img src="docs/icon-256.png" width="168" alt="TetraForge">
</p>

<h1 align="center">TetraForge</h1>

<p align="center"><strong>Unpack it. Find the entry. Compare every engine.</strong></p>

<p align="center">One bench for <strong>OllyDbg 1.10</strong>, <strong>IDA Pro</strong>, <strong>Ghidra</strong> and <strong>REA</strong><br>
live debugging, static decompilation and packer analysis behind a single MCP surface.</p>

<p align="center">
  <a href="https://pypi.org/project/tetraforge/"><img src="https://img.shields.io/pypi/v/tetraforge.svg" alt="PyPI"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT">
</p>

<p align="center">
  <img src="docs/demo.svg" width="920" alt="TetraForge pe_inspect output for kernel32.dll">
</p>

TetraForge is an **MCP server for reverse engineering on Windows**. It finds the
**original entry point (OEP)** of a packed executable, finds **DllMain** inside a
packed DLL, plans **VMProtect 3.x** unpacking from the PE header, and routes
decompilation to **OllyDbg, IDA Pro, Ghidra or REA** so the same function comes
back from every engine at once.

- **Live debugging** through a native OllyDbg plugin over a local named pipe
- **Static analysis** routed to IDA, Ghidra or REA, whichever is reachable
- **Unpacking** with `POPAD`/`JMP` original-entry-point discovery
- **DLL support** with `DllMain` discovery from the loader startup routine
- **PE inspection** with sections, entropy, imports and packer heuristics
- **Cross-engine correlation** so one address is decompiled by every backend

## Install

Python 3.10+ on Windows. The wheel is attached to every release:

```powershell
curl.exe -L -o tetraforge.whl https://github.com/stephwolf0/tetraforge/releases/latest/download/tetraforge-0.4.1-py3-none-any.whl
python -m pip install tetraforge.whl
tetraforge --transport stdio
```

The agent skill installs with npm, no Python needed:

```bash
npx tetraforge skill
```

From source, if you want the plugin tree too:

```powershell
git clone https://github.com/stephwolf0/tetraforge
cd tetraforge
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
tetraforge --transport stdio
```

## Wire it into your MCP client

```json
{
  "mcpServers": {
    "tetraforge": {
      "command": "tetraforge",
      "args": ["--transport", "stdio"]
    }
  }
}
```

That is the whole setup for static work. `pe_inspect`, `pe_unpack_plan`,
`olly_find_entry` and `olly_find_dllmain` need nothing else running. The
backends are optional and each one degrades independently.


Current release: **0.4.1** · Native plugin: **2.8** · Bridge protocol: **2**

The repository is source-first. Compiled DLLs, SDK files, caches, samples and
machine-specific paths are intentionally excluded.

## Why this exists

Unpacking a packed binary is a known procedure: identify the packer, land on the
entry point, walk the stub, find the `POPAD`/`JMP` tail, breakpoint the jump
target, dump, rebuild the imports. Every tutorial describes it and every analyst
does it by hand. TetraForge automates the mechanical half and hands the rest to
the tools that already do it well.

The bridge does not replace IDA, Ghidra or REA. It reasons over all of them at
once and keeps the answer honest: a backend that is not running says so instead
of returning an empty result that looks like a finding.

## Architecture

```text
MCP client
    |
    | stdio / streamable HTTP / SSE
    v
TetraForge MCP server
    |
    +-- named pipe  \\.\pipe\OllyBridge110  ->  OllyDbg 1.10 plugin -> debugger APIs
    +-- HTTP MCP    http://127.0.0.1:13337  ->  ida-pro-mcp        -> IDA Pro
    +-- HTTP REST   http://127.0.0.1:8080   ->  GhidraMCP          -> Ghidra
    +-- MCP         stdio or HTTP           ->  rea-agents         -> REA engines
```

Tool names are namespaced by intent, not by backend. `olly_*` is the live
debugger. `rev_*` routes across the static engines. `pe_*` is file-level
inspection that needs no session at all.

## Entry points

`tetraforge` is the primary command. The older names still work:

```powershell
ollyforge --transport stdio
ollydbg-mcp --transport stdio
python .\server.py --transport stdio
```


## Backends

TetraForge starts with every adapter enabled and degrades gracefully. Nothing is
required except the one you actually use.

| Backend | Transport | Default endpoint | What it adds |
|---|---|---|---|
| `olly` | named pipe | `\\.\pipe\OllyBridge110` | live registers, memory, breakpoints, stepping, OEP scan |
| `ida` | HTTP MCP | `http://127.0.0.1:13337/mcp` | decompilation, xrefs, strings, renaming |
| `ghidra` | HTTP REST | `http://127.0.0.1:8080` | decompilation, xrefs, strings, comments |
| `rea` | stdio or HTTP MCP | auto-detected | peer analysis, engine choice, passthrough tools |

Configuration:

```powershell
$env:OLLYDBG_PIPE_NAME  = '\\.\pipe\OllyBridge110'
$env:OLLYDBG_TIMEOUT_SECONDS = '5'
$env:OLLYDBG_MCP_BACKENDS = 'olly,ida,ghidra,rea'
$env:IDA_MCP_URL        = 'http://127.0.0.1:13337/mcp'
$env:GHIDRA_MCP_URL     = 'http://127.0.0.1:8080'
$env:REA_MCP_URL        = 'http://127.0.0.1:8765/mcp'   # or leave unset
$env:REA_MCP_COMMAND    = 'npx -y rea-agents'           # or a local `rea`
```

`--backends olly,ida` narrows the set for a session. See
[docs/BACKENDS.md](docs/BACKENDS.md) for the routing rules and the adapter
contract.

## Unpacking

The full workflow lives in [docs/UNPACKING.md](docs/UNPACKING.md). The short
version, with the debuggee paused inside the packer stub:

```text
pe_inspect("C:\\samples\\packed.exe")      -> section entropy, imports, packer hints
olly_unpack_plan()                          -> POPAD/JMP candidates + dump procedure
olly_run_to_oep("0x0040124A", confirm=True) -> breakpoint the OEP and run to it
olly_verify_oep("0x0040124A")               -> confirm EIP landed, show the code
```

For a DLL the same scan targets the loader startup routine instead:

```text
olly_find_dllmain()      -> the call carrying fdwReason = DLL_PROCESS_ATTACH
olly_dllmain_plan()      -> candidate DllMain + how to land on it
olly_find_entry("C:\\samples\\packed.dll")  -> branches on the PE characteristics
```

`DllMain` is not guessed from a prologue pattern. The startup routine calls it
with three arguments and `DLL_PROCESS_ATTACH` (`1`) is the anchor, so the first
direct call preceded by a pushed `1` inside the startup window is the candidate.
Register-indirect calls are reported as unresolved instead of being given a
made-up target.

### VMProtect

VMProtect does not end its stub with `POPAD`/`JMP`, so the OEP scan is expected
to find nothing. `olly_vmp_plan(path)` reports what the PE header actually says:

- the generated `.vmp0`/`.vmp1`/`.vmp2` family, or the randomised base the
  template also uses
- the original code sections, with up to four hardware execute breakpoint targets
- TLS callbacks, which run before the entry point and can execute VM code
- overlay size and the reason a `POPAD` hit inside a VM section is not trustworthy

`olly_find_entry(path)` returns `strategy: "vmp"` automatically when the stub
scan comes back empty on a protected image.

## PE inspection

`pe_inspect` parses the image directly, with no debugger and no signature
database:

- machine, image base, subsystem, DLL flag
- section table with per-section entropy over a bounded sample
- entry point, entry section, high-entropy sections
- import directory with DLL name and function list
- packer hints from section names, import footprint, entropy and entry placement

Hints carry a confidence. `likely_packed` only turns true on high-confidence
evidence, and an empty hint list never proves an image is clean.

## Tools

The server exposes 53 tools. The ones that matter day to day:

| Tool | Purpose |
|---|---|
| `rev_backends` | health, transport, endpoint and capability list for every adapter |
| `rev_decompile` | decompile by address or name, routed IDA → Ghidra → REA |
| `rev_disassemble` | disassembly from the chosen or first capable backend |
| `rev_functions` / `rev_strings` | bounded paging with an optional pattern filter |
| `rev_xrefs` | incoming or outgoing references |
| `rev_diff` | the same function from every capable backend, side by side |
| `rev_rename` / `rev_comment` | database writes, `confirm=true` required |
| `rev_rea_call` | any tool the REA server advertises |
| `pe_inspect` | static PE report with packer heuristics |
| `olly_scan_oep` | bounded `POPAD` + `JMP` scan from the current EIP |
| `olly_unpack_plan` | OEP candidates plus the dump procedure |
| `olly_find_dllmain` | loader-startup scan for the `DllMain` call |
| `olly_vmp_plan` | VMProtect sections, TLS callbacks and breakpoint targets |
| `olly_run_to_oep` | breakpoint and run to a candidate, `confirm=true` required |
| `olly_snapshot` | status, registers, EIP, stack and nearby disassembly |

Everything the OllyDbg bridge exposed before is still there under `olly_*`:
memory reads, disassembly, breakpoints, hardware breakpoints, labels, comments,
stepping, pause sequencing and module/thread enumeration.

## Safety defaults

Operations that can destroy debugger state require explicit confirmation:

- `olly_write_memory(..., confirm=true)`
- `olly_clear_all_breakpoints(confirm=true)`
- `olly_prepare_session(clear_breakpoints=true, confirm_clear=true)`
- `olly_run_to_oep(..., confirm=true)`
- `rev_rename(..., confirm=true)` and `rev_comment(..., confirm=true)`

The native plugin independently blocks memory writes, breakpoint changes, labels
and comments unless OllyDbg was started with `OLLYBRIDGE_ALLOW_MUTATIONS=1`.
`start_olly_bridge.ps1` forces that to `0` by default and enables it only with
`-EnableNativeMutations`, so direct same-user pipe access is gated too, and MCP
confirmation stays a second, separate layer.

The native pipe rejects remote clients and applies an owner-only Windows access
rule. That reduces accidental cross-user access; it is not a substitute for
running the debugger and the MCP server under a trusted Windows account. Do not
expose the MCP server to untrusted networks or users.

## Requirements

- Windows
- Python 3.10 or newer
- OllyDbg 1.10 for the live backend
- 32-bit Microsoft Visual C++ build tools and the genuine OllyDbg `Plugin.h`
  to rebuild the plugin
- IDA, Ghidra and REA are optional and only needed for the adapters you use

The Python dependency is pinned to the compatible MCP Python SDK v1 line until
the project is deliberately migrated to SDK v2.

## Build the native plugin

```powershell
.\plugin_stub\build_plugin.ps1 `
  -SdkDir 'C:\Path\To\OllyDbg110SDK' `
  -OutputDir '.\build\native'
```

Open a **32-bit Visual Studio Native Tools** prompt first. The script refuses
the repository's test-only SDK shim, compiles C89 with `/J`, treats warnings as
errors, links `Kernel32`, `User32` and `Advapi32`, verifies the image is 32-bit
x86 and verifies all nine OllyDbg callback exports.

A successful build produces `build/native/OllyBridge110.dll`. Copy it into the
plugin directory configured by `ollydbg.ini` and restart OllyDbg.

## Safer launcher

```powershell
powershell -ExecutionPolicy Bypass -File .\start_olly_bridge.ps1 `
  -OllyDir 'C:\Tools\OllyDbg' `
  -PluginDir 'C:\Tools\OllyDbg\Plugins' `
  -TargetExe 'C:\samples\packed.exe' `
  -RestartOlly
```

The script validates paths, backs up `ollydbg.ini` before changing the plugin
path, and never terminates an existing OllyDbg process unless `-RestartOlly` is
supplied. `-EnableNativeMutations` turns on writes, breakpoint changes, labels
and comments. `-SkipServer` launches only the debugger.

## Runtime smoke test

```powershell
.\integration\run_runtime_smoke.ps1 `
  -OllyDir 'C:\Tools\OllyDbg' `
  -PluginDir 'C:\Tools\OllyDbg\Plugins' `
  -SdkDir 'C:\Path\To\OllyDbg110SDK' `
  -RestartOlly
```

The harness builds the plugin with the genuine SDK, builds a controlled 32-bit
target, launches it and writes a structured report to
`build/runtime-smoke/olly_smoke_report.json`. The default run is read-only;
`-AllowMutations` and `-AllowExecution` are separate opt-ins.

## Project status

The Python server, native bridge source, backend adapters, PE parser, unpacking
scanners, strict parsers, pipe transport and controlled x86 target are covered
by linting, portable C89 harnesses, Windows Python tests, real named-pipe tests
and a complete x86 DLL compile/link/export check. Final ABI confirmation still
requires the genuine-SDK runtime smoke test inside a real OllyDbg 1.10
installation.

## Agent skill

`skills/tetraforge/SKILL.md` packages the whole bench for an agent: how to stand
up OllyDbg with the native plugin, IDA MCP and Ghidra MCP, how to route through
REA, then identify, unpack, find the entry point, correlate and report. Drop it
into a skills directory and the agent picks the right tool instead of guessing.

Install it with npm:

```bash
npx tetraforge skill
```

That writes the skill into `~/.config/opencode/skills/tetraforge/` and
`~/.claude/skills/tetraforge/` when those hosts are present. Use
`--project` for `./.claude/skills`, `--dir <path>` for anywhere else.

```bash
npx tetraforge mcp       # print the MCP client configuration
npx tetraforge doctor    # check python, the server and the skill
```


## License

MIT. See [LICENSE](LICENSE).
