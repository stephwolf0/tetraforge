---
name: ollyforge
description: Unpack it, find the entry, compare every engine. Use when a task needs OllyDbg-level live debugging, an original entry point (OEP) for a packed executable, DllMain discovery inside a packed DLL, static packer identification from a PE image, or one function decompiled by IDA, Ghidra and REA side by side through the OllyForge MCP server.
---

# OllyForge

**Unpack it. Find the entry. Compare every engine.**

One MCP server over four engines: a live OllyDbg 1.10 session on a named pipe,
IDA Pro, Ghidra, and REA. Route tool calls by intent instead of remembering
which engine is running.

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

Do not open two tools to answer one question. `rev_backends` names what is
reachable; everything else routes automatically and falls back with a visible
attempt record.

## Unpacking a packed executable

1. `pe_inspect(path)` — read entropy, imports, entry section and packer hints.
   Hints carry confidence; `likely_packed` is only true on high confidence.
2. Open the target in OllyDbg and stop inside the stub.
3. `olly_scan_oep()` — bounded scan for `POPAD` followed by a direct jump.
   Every candidate reports the `POPAD` address, the jump address, the jump text
   and the target.
4. `olly_unpack_plan()` — candidates plus the dump procedure.
5. `olly_run_to_oep(oep, confirm=true)` — hardware breakpoint and run.
6. `olly_verify_oep(oep)` — confirm `at_oep` and inspect the code.
7. Dump with OllyDump, fix the IAT with Scylla.
8. `rev_diff(oep)` — correlate the dumped image across every engine.

Rules that keep the result honest:

- A `POPAD` + `PUSH`/`RET` hit returns `oep: null`. The target is computed, not
  encoded. Step through it.
- Register-indirect jumps never produce a guessed target.
- `truncated: true` means the instruction budget ran out. Scan again from a
  lower `start=` or raise `max_instructions`.
- If the OEP breakpoint never hits, the candidate was a decoy. Resume the scan
  from the jump target.

## VMProtect images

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

## Unpacking a packed DLL

There is no `main`. The loader calls the startup routine with
`(hinst, fdwReason, reserved)` and that routine calls `DllMain`. The anchor is
`DLL_PROCESS_ATTACH` (`1`): inside the startup window, the first direct call
preceded by a pushed `1` is the `DllMain` call.

1. `olly_find_dllmain()` — candidates with call site, pushed argument, target and
   prologue.
2. `olly_dllmain_plan()` — the best candidate plus how to land on it.
3. `olly_find_entry(path)` — branches on the PE: `kind: "dll"` runs this path,
   `kind: "exe"` runs the OEP path.

A `dllmain: null` result means an indirect call. Step into it; do not invent an
address.

## Correlating engines

`rev_decompile` routes IDA → Ghidra → REA and reports the attempts that failed.
`rev_diff` asks every capable backend and returns the results side by side.

Use `rev_diff` when a conclusion depends on more than one decompiler, when one
engine produced something suspicious, or when a function address came out of a
dump and needs a second opinion.

A backend that is not running says so. An empty result is never treated as a
negative finding.

## Database writes

`rev_rename` and `rev_comment` write into an IDA or Ghidra database and require
`confirm=true`. `olly_write_memory` and `olly_clear_all_breakpoints` require the
same. The native plugin keeps its own gate: writes stay blocked unless OllyDbg
was launched with `OLLYBRIDGE_ALLOW_MUTATIONS=1`.

## Reporting

State per claim whether it is observed, inferred or unknown:

- observations carry an address and the instruction or section that produced it
- inferences name the heuristic (`import-footprint`, `entropy`, `popad+jmp`)
- unknowns stay unknown: indirect jumps, truncation, unreachable backends

Never present a packer name as certainty from one hint. `UPX0` in the section
table is strong; a high-entropy section alone is not a packer.
