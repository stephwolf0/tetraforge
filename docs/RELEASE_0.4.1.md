# TetraForge 0.4.1

**Unpack it. Find the entry. Compare every engine.**

This release fixes the 64-bit address bug and makes the repository installable
in one line.

## The bug

`pe_inspect` reported a wrong `image_base` and a wrong `entry_va` for every
PE32+ image. The image base was read at optional-header offset `+28`, which is
correct for PE32 and wrong for PE32+, where `BaseOfData` is removed and the
field widens to 64 bits at `+24`.

What the parser returned for `C:\Windows\System32\kernel32.dll` before:

```text
image_base  0x0000100000000001
entry_va    0x0000100000017411
```

Those numbers are `SectionAlignment` and `FileAlignment` packed into one 64-bit
read. After:

```text
image_base  0x0000000180000000
entry_va    0x0000000180017410
```

Affected: `pe_inspect`, `pe_unpack_plan`, `olly_find_entry`,
`olly_find_dllmain`, `olly_dllmain_plan` and `olly_vmp_plan` on any 64-bit
binary, plus TLS callback resolution, which is relative to the image base.

`tests/test_pe.py::test_pe32_plus_image_base_is_read_from_the_wide_field` pins
the layout so it cannot regress. The fixture builder now emits both PE32 and
PE32+ headers.

## Install in one line

The wheel is attached to this release:

```powershell
curl.exe -L -o tetraforge.whl https://github.com/stephwolf0/tetraforge/releases/latest/download/tetraforge-0.4.1-py3-none-any.whl
python -m pip install tetraforge.whl
```

## Presentation

- README header is centred, with the monochrome medallion above the title
- `docs/demo.svg` shows real `pe_inspect` output for `kernel32.dll`
- install and MCP client configuration are above the fold
- `server.json` for the official MCP registry
- README opener now names the queries people actually search: MCP server,
  reverse engineering, original entry point, DllMain, VMProtect, packed
  executable, PE header, decompilation

## Verification

```text
131 passed, 2 skipped
ruff check . -> clean
54 tools
```

The two skipped tests assert against `.github/workflows/python.yml`, which is
not part of the published tree; they skip instead of failing to collect.

## Artifact

`tetraforge-0.4.1-py3-none-any.whl`
