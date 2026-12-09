# OllyForge 0.3.0

**Unpack it. Find the entry. Compare every engine.**

One MCP server that puts a live OllyDbg 1.10 session, IDA Pro, Ghidra and REA on
the same bench. Ask once, get the debugger's view, the decompiler's view and a
second opinion side by side.

## What is new

### Three new backends

| Backend | Transport | What it adds |
|---|---|---|
| `olly` | named pipe `\\.\pipe\OllyBridge110` | live registers, memory, breakpoints, stepping, OEP scan |
| `ida` | HTTP MCP | decompilation, xrefs, strings, renaming |
| `ghidra` | HTTP REST | decompilation, xrefs, strings, comments |
| `rea` | stdio or HTTP MCP | peer analysis, engine choice, passthrough tools |

`rev_decompile` routes IDA -> Ghidra -> REA and reports every failed attempt.
`rev_diff` asks every capable backend and returns the results side by side. A
backend that is not running says so instead of returning an empty result that
looks like a finding.

### Unpacking

- `olly_scan_oep` / `olly_unpack_plan` — bounded `POPAD`/`JMP` scan with the dump
  procedure. A `POPAD` + `PUSH`/`RET` hit returns `oep: null` because the target
  is computed, not encoded. Register-indirect jumps never produce a guess.
- `pe_inspect` — sections, per-section entropy, imports, entry placement, TLS
  callbacks, overlay size and packer hints that carry a confidence.
- `olly_run_to_oep` / `olly_verify_oep` — breakpoint, run, confirm `at_oep`.

### DLLs and DllMain

A DLL has no `main`. The loader calls the startup routine with
`(hinst, fdwReason, reserved)` and that routine calls `DllMain`. The anchor is
`DLL_PROCESS_ATTACH` (`1`): inside the startup window, the first direct call
preceded by a pushed `1` is the `DllMain` call.

- `olly_find_dllmain` — call site, pushed argument, target and prologue.
- `olly_dllmain_plan` — the best candidate plus how to land on it.
- `olly_find_entry(path)` — branches on the PE: `kind: "dll"` runs the DllMain
  path, `kind: "exe"` runs the OEP path.

An indirect call comes back with `dllmain: null` and a note. It is never given a
made-up address.

### VMProtect

VMProtect has no `POPAD`/`JMP` tail, so the OEP scan finding nothing is the
correct result. `olly_vmp_plan(path)` reports what the PE header actually says:

- the generated `.vmp0`/`.vmp1`/`.vmp2` family, or the randomised base the
  template also uses
- the original code sections, with up to four hardware execute breakpoint targets
- TLS callbacks, which run before the entry point and can execute VM code
- overlay size and the reason a `POPAD` hit inside a VM section is not trustworthy

`olly_find_entry` returns `strategy: "vmp"` automatically when the stub scan
comes back empty on a protected image.

## Tool surface

54 tools. All previous `olly_*` tools are unchanged.

## Safety defaults

Operations that can destroy debugger state require explicit confirmation:
`olly_write_memory`, `olly_clear_all_breakpoints`, `olly_prepare_session`,
`olly_run_to_oep`, `rev_rename`, `rev_comment`.

The native plugin keeps its own independent gate: writes, breakpoint changes,
labels and comments stay blocked unless OllyDbg was started with
`OLLYBRIDGE_ALLOW_MUTATIONS=1`. The pipe rejects remote clients and applies an
owner-only access rule.

## Install

```powershell
python -m pip install ollyforge-0.3.0-py3-none-any.whl
ollyforge --transport stdio
```

Requires Windows and Python 3.10 or newer. OllyDbg 1.10 is only needed for the
live backend; IDA, Ghidra and REA are optional and only needed for the adapters
you use.

## Verification

132 tests pass, `ruff check .` is clean, and the server builds 54 tools.

## Artifact

`ollyforge-0.3.0-py3-none-any.whl` (SHA256 below).
