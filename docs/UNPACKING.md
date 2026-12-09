# Unpacking executables and DLLs

Packing compresses an image and ships its decompression stub inside the same
file. Unpacking means finding the moment the stub hands control back to the
original code, then dumping that code out.

The original entry point (`OEP`) is that handoff for an executable. For a DLL
the loader calls `DllMain` from the startup routine, so the handoff lands on
`_DllMainCRTStartup` first and `DllMain` is one call deeper.

## Step 1 — identify the packer

```text
pe_inspect("C:\\samples\\packed.exe")
```

The report gives the section table with per-section entropy, the entry point and
its section, the import footprint, and hints with confidence:

- `section-name` — `UPX0`, `.aspack`, `.vmp0`, `.MPRESS1` and friends (high)
- `import-footprint` — a handful of imports, all loader stubs (high);
  no import directory at all (medium)
- `entropy` — the entry section is compressed-looking, 7.2 or above (high)
- `entry-placement` — the entry sits in the last executable section (medium)
- `section-flags` — executable sections are also writable (medium)

`likely_packed` only turns true on high-confidence evidence. An empty hint list
does not prove the image is clean; it means this static pass found nothing.

## Step 2 — reach the stub

Open the target in OllyDbg and let it stop at the entry point. If the debuggee
is already running, pause it inside the stub:

```text
olly_pause()
olly_snapshot()
```

You are in the right place if the first instructions are `PUSHAD`, a
`CALL`/`POP` pair, or a loop building an import table.

## Step 3 — find the original entry point

```text
olly_scan_oep()
```

The scanner walks forward from the current `EIP` in bounded pages and looks for
the classic epilogue: `POPAD` (or `POPA`) followed by a direct jump. Each hit
reports the `POPAD` address, the jump address, the jump text and the target:

```json
{
  "oep": "0x0040124A",
  "via": "popad+jmp",
  "popad_address": "0x004011F0",
  "jump_address": "0x004011F1",
  "jump_instruction": "JMP SHORT 0040124A"
}
```

Variants and limits:

- `POPAD` followed by `PUSH`/`RET` reports a candidate with `oep: null` and a
  note, because the target is computed rather than encoded.
- Register-indirect jumps (`JMP EAX`, `JMP DWORD PTR [...]`) never produce a
  guessed target.
- The scan is bounded by `max_instructions` (20 000 default) and stops when
  memory stops being readable. `truncated: true` means the budget ran out
  before the scan did.

Some packers obfuscate the tail. If nothing is found, scan from a lower address
with `start=`, raise the budget, or step manually to the first `POPAD` and run
`olly_scan_oep` from there.

## Step 4 — breakpoint the OEP and run to it

```text
olly_unpack_plan()
olly_run_to_oep("0x0040124A", confirm=true)
olly_verify_oep("0x0040124A")
```

`olly_run_to_oep` sets a hardware execute breakpoint and runs. It requires
`confirm=true` because it changes debuggee state. `olly_verify_oep` reports
`at_oep` by comparing the canonical address with `EIP` and prints the code there.

If the breakpoint never hits, the candidate is a decoy or an intermediate
unpacking stage; resume the scan from the jump target and run it again.

## Step 5 — dump

1. Leave `EIP` at the OEP.
2. `Plugins → OllyDump → Dump debugged process`.
3. Dump with import rebuilding unchecked first.
4. Run Scylla (or OllyDump's rebuild) and fix the IAT.
5. Save as `<name>_unpacked.exe`.

Then reopen the dump in IDA, Ghidra or REA and correlate:

```text
rev_diff("0x00401000")
```

## DLLs

A DLL has no `main`. The loader calls the startup routine with
`(hinst, fdwReason, reserved)` and that routine calls `DllMain`. The anchor is
`DLL_PROCESS_ATTACH` (`1`): inside the startup window, the first direct call
preceded by a pushed `1` is the `DllMain` call.

```text
olly_find_dllmain()
olly_dllmain_plan()
```

The scan reports the call site, the pushed argument, the direct target and the
target's prologue. Register-indirect calls come back with `dllmain: null` and a
note telling you to step into them.

To branch automatically on the file kind:

```text
olly_find_entry("C:\\samples\\packed.dll")
```

`kind: "dll"` runs the `DllMain` path; `kind: "exe"` runs the OEP path.

In a packed DLL the stub's tail jump lands on the startup routine, not on
`DllMain`. Dump at that handoff the same way, then re-run the scan on the
unpacked image to confirm the call survived the dump.

## VMProtect

VMProtect 3.x is not a stub packer in the `PUSHAD`/`POPAD` sense. It decompresses
the original image from a loader, resolves imports at runtime, and transfers
control through computed jumps, so `olly_scan_oep` finding nothing is the
correct result rather than a failure.

```text
pe_inspect("C:\\samples\\protected.exe")
olly_vmp_plan("C:\\samples\\protected.exe")
```

### How the section layout is built

The protector appends its index to a single configurable base name
(`VMCodeSectionName`, `.vmp` by default), so a default project produces
`.vmp0`, `.vmp1`, `.vmp2` in that order:

| Suffix | Contents | Flags |
|---|---|---|
| `.vmp0` | relocated fixups, when not optimised away | read, discardable |
| `.vmp1` | relocated resources, when not optimised away | read, discardable |
| `.vmp2` | VM code and loader | read, executable, writable |

An image with only some of those steps skipped produces only the sections it
needs. The generated section is last and is the one the entry point is rewritten
to point at, so `entry_section` from `pe_inspect` names the protector, never the
original code.

The project template also randomises the base name to `.` plus three
alphanumerics. That is why `pe_inspect` reports a `section-family` hint on the
shape of the family and not only on the literal `.vmp` string: a family of two or
more sections sharing a base with consecutive numeric suffixes is generated, and
that is stronger evidence than any single name.

### What to expect in the report

- `section_families` groups the generated sections by base and names the packer.
- `tls_callbacks` lists TLS callbacks, which run before the entry point. VM code
  can execute from a callback, so they are breakpointed before anything else.
- `overlay_size` measures data past the last section, where a licence blob or a
  second stage usually lives.
- Entropy near 8 is normal. The packer is LZMA level 9 with a 16 MiB dictionary,
  not a weak compressor.

### Reaching the original entry point

```text
olly_vmp_plan("C:\\samples\\protected.exe")
olly_find_entry("C:\\samples\\protected.exe")
```

`olly_find_entry` runs the `POPAD` scan first. When it comes back empty on a
VMProtect image it returns `strategy: "vmp"` with the same plan, so the caller
never has to know which packer it is looking at.

The plan lists the original code sections and up to four hardware execute
breakpoint targets, one per section, computed from the PE header:

1. Breakpoint every TLS callback first.
2. Set hardware execute breakpoints on the original code sections.
3. Run, then take the first stop that is not inside a VM section.
4. `olly_lookup_address` at the stop confirms the module and the section.
5. Dump, then rebuild the IAT with Scylla. The loader built it at runtime, so the
   file's import directory does not describe it.

Two traps worth naming:

- A `POPAD` inside a VM section is VM bytecode that happens to decode as
  `POPAD`. It is not a stub tail, and the scan will not report it as one because
  it still requires a direct jump after it.
- The protector writes CRC tables over the non-writable sections and a CRC of
  the loader. A dumped image that is patched anywhere in those ranges fails the
  check at runtime. Dump the loaded image and leave the CRC-covered bytes alone.

Protector debug builds fill erased regions with `0xCC` instead of random bytes,
which is visible in a hex dump as a run of `INT3`.

## What the automation does not claim

- It does not identify every packer; it reports evidence, not a verdict.
- It does not rebuild imports.
- It does not prove a dump is complete or runnable.
- It never synthesises an entry point it could not read.

Those remain analyst decisions, which is why each tool returns the addresses and
the instructions it used to reach them.
