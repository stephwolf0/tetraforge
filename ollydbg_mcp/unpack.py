"""Original-entry-point discovery for packed executables.

This is the automation behind the classic OllyDbg unpacking recipe: walk the
unpacking stub, find ``POPAD`` (or ``POPA``) followed by a direct jump, and
report the jump target as the original entry point. The scan is bounded by both
an instruction budget and a page budget, and it never guesses a target out of a
register-indirect jump.
"""

from __future__ import annotations

import re
from typing import Any, Protocol

from .backends.base import BackendError, normalize_address
from .protocol import normalize_address as normalize_olly_address
from .protocol import positive

PAGE_SIZE = 32
MAX_INSTRUCTIONS = 20_000
MAX_CANDIDATES = 32
STUB_MARKERS = ("POPAD", "POPA", "POPAL")
REGISTER_NAMES = {
    "EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP",
    "AX", "BX", "CX", "DX", "RAX", "RBX", "RCX", "RDX",
}
HEX_TOKEN = re.compile(r"\b([0-9A-Fa-f]{4,16})\b")
JMP_MNEMONIC = re.compile(r"^(JMP|JMPE)\b", re.IGNORECASE)


class Disassembler(Protocol):
    def read_disasm(self, address: str | int, count: int = 8) -> dict[str, Any]: ...

    def get_eip(self) -> dict[str, Any]: ...


def instruction_mnemonic(instruction: str) -> str:
    text = instruction.strip().upper()
    if not text:
        return ""
    return text.split()[0]


def jump_target(instruction: str) -> int | None:
    """Return the direct target of a jump instruction, or ``None``.

    OllyDbg renders direct jumps as ``JMP SHORT 0040124A`` or
    ``JMP NEAR 00401334``. Register-indirect jumps carry no target and are
    reported as unknown rather than inferred.
    """
    text = instruction.strip()
    if not JMP_MNEMONIC.match(text):
        return None
    upper = text.upper()
    if any(register in upper.split() for register in REGISTER_NAMES):
        return None
    if "PTR" in upper or "[" in upper:
        return None
    matches = HEX_TOKEN.findall(upper)
    if not matches:
        return None
    try:
        return int(matches[-1], 16)
    except ValueError:
        return None


def scan_stub(
    disassemble: Disassembler,
    start: str | int | None = None,
    max_instructions: int = MAX_INSTRUCTIONS,
    max_candidates: int = MAX_CANDIDATES,
) -> dict[str, Any]:
    positive(max_instructions, "max_instructions", MAX_INSTRUCTIONS)
    positive(max_candidates, "max_candidates", MAX_CANDIDATES)

    if start is None:
        eip = disassemble.get_eip()
        address_text = eip.get("eip")
        if not address_text:
            raise BackendError("no active EIP; pause the debuggee before scanning")
        start = address_text
    address = int(normalize_olly_address(start), 16)

    candidates: list[dict[str, Any]] = []
    visited = 0
    pages = 0
    max_pages = (max_instructions + PAGE_SIZE - 1) // PAGE_SIZE
    stub_hits: list[dict[str, Any]] = []
    previous: dict[str, Any] | None = None

    while visited < max_instructions and pages < max_pages and len(candidates) < max_candidates:
        page = disassemble.read_disasm(f"0x{address:08X}", PAGE_SIZE)
        lines = page.get("lines") or []
        if not lines:
            break
        pages += 1
        for line in lines:
            if visited >= max_instructions:
                break
            visited += 1
            instruction = str(line.get("instruction") or "")
            size = int(line.get("size") or 0) or 1
            line_address = int(normalize_olly_address(line.get("address") or address), 16)
            mnemonic = instruction_mnemonic(instruction)

            if mnemonic in STUB_MARKERS:
                stub_hits.append({"address": f"0x{line_address:08X}", "instruction": instruction})

            if previous is not None and previous["mnemonic"] in STUB_MARKERS:
                target = jump_target(instruction)
                if target is not None:
                    candidates.append(
                        {
                            "oep": f"0x{target:08X}",
                            "via": "popad+jmp",
                            "popad_address": previous["address"],
                            "jump_address": f"0x{line_address:08X}",
                            "jump_instruction": instruction,
                        }
                    )
                    if len(candidates) >= max_candidates:
                        break
                elif mnemonic in {"PUSH", "RET"}:
                    candidates.append(
                        {
                            "oep": None,
                            "via": "popad+push/ret",
                            "popad_address": previous["address"],
                            "jump_address": f"0x{line_address:08X}",
                            "jump_instruction": instruction,
                            "note": "target is computed; step until EIP leaves the stub",
                        }
                    )

            previous = {
                "mnemonic": mnemonic,
                "address": f"0x{line_address:08X}",
                "instruction": instruction,
            }
            address = line_address + size

        if not lines:
            break

    return {
        "ok": True,
        "start": f"0x{int(normalize_olly_address(start), 16):08X}",
        "instructions_scanned": visited,
        "pages_scanned": pages,
        "stub_markers": stub_hits[:MAX_CANDIDATES],
        "candidates": candidates,
        "truncated": visited >= max_instructions,
    }


def plan_unpack(
    disassemble: Disassembler,
    start: str | int | None = None,
    max_instructions: int = MAX_INSTRUCTIONS,
) -> dict[str, Any]:
    """Scan for the OEP and return the full dump procedure for the best hit."""
    scan = scan_stub(disassemble, start=start, max_instructions=max_instructions)
    resolved = [entry for entry in scan["candidates"] if entry.get("oep")]
    chosen = resolved[0] if resolved else (scan["candidates"][0] if scan["candidates"] else None)

    if chosen is None:
        return {
            "ok": False,
            "error": "no POPAD/JMP stub marker found in the scanned range",
            "scan": scan,
            "next": [
                "confirm you are paused inside the unpacking stub, not the entry point",
                "raise max_instructions, or scan from a lower address with start=",
                "some packers use PUSH/CALL or an obfuscated jump table instead of POPAD",
            ],
        }

    oep = chosen.get("oep")
    steps = [
        f"set a hardware execute breakpoint at {oep}" if oep else "step until EIP leaves the stub",
        "run; the debugger stops at the original entry point",
        "Plugins -> OllyDump -> Dump debugged process",
        "uncheck 'Rebuild import table' first, dump, then run Scylla and fix the IAT",
        "save as <name>_unpacked.exe and reopen it in IDA, Ghidra or REA",
    ]
    return {
        "ok": True,
        "oep": oep,
        "candidate": chosen,
        "scan": scan,
        "steps": steps,
        "resume_hint": f"rev_run_to_oep() will breakpoint {oep} and run to it" if oep else None,
    }


def verify_oep(disassemble: Disassembler, address: str | int, count: int = 8) -> dict[str, Any]:
    positive(count, "count", 32)
    canonical = normalize_address(address)
    eip = disassemble.get_eip()
    current = normalize_address(eip.get("eip")) if eip.get("eip") else None
    listing = disassemble.read_disasm(canonical, count)
    return {
        "ok": True,
        "address": canonical,
        "eip": current,
        "at_oep": current == canonical,
        "disassembly": listing.get("lines", []),
    }


# ---------------------------------------------------------------------------
# DLL entry discovery
# ---------------------------------------------------------------------------

DLL_PROCESS_ATTACH = 1
CALL_LOOKBACK = 12
DLLMAIN_WINDOW = 4
IMMEDIATE = re.compile(r"^[0-9A-Fa-f]{1,16}$")
CALL_MNEMONIC = re.compile(r"^CALL\b", re.IGNORECASE)


def push_immediate(instruction: str) -> int | None:
    """Return the immediate operand of ``PUSH`` as OllyDbg renders it (hex).

    OllyDbg prints immediates in hexadecimal, so ``PUSH 1`` is one and
    ``PUSH 10`` is sixteen. Register and memory operands return ``None``.
    """
    parts = instruction.strip().split(None, 1)
    if len(parts) != 2 or parts[0].upper() != "PUSH":
        return None
    token = parts[1].strip().split(",")[0].strip()
    if not IMMEDIATE.match(token):
        return None
    if token.upper() in REGISTER_NAMES:
        return None
    try:
        return int(token, 16)
    except ValueError:
        return None


def scan_dllmain(
    disassemble: Disassembler,
    start: str | int | None = None,
    max_instructions: int = 4000,
    max_candidates: int = 8,
) -> dict[str, Any]:
    """Locate ``DllMain`` from the loader startup routine.

    ``_DllMainCRTStartup`` receives ``(hinst, fdwReason, reserved)`` and calls
    ``DllMain`` with those three arguments. That makes ``DLL_PROCESS_ATTACH``
    (``1``) the anchor: the first direct call preceded by a pushed ``1`` inside
    the startup routine is the real entry. Register-indirect calls are reported
    without a target rather than guessed.
    """
    positive(max_instructions, "max_instructions", MAX_INSTRUCTIONS)
    positive(max_candidates, "max_candidates", MAX_CANDIDATES)

    if start is None:
        eip = disassemble.get_eip()
        address_text = eip.get("eip")
        if not address_text:
            raise BackendError("no active EIP; pause the debuggee before scanning")
        start = address_text
    address = int(normalize_olly_address(start), 16)

    window: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    visited = 0
    pages = 0
    max_pages = (max_instructions + PAGE_SIZE - 1) // PAGE_SIZE

    while visited < max_instructions and pages < max_pages and len(candidates) < max_candidates:
        page = disassemble.read_disasm(f"0x{address:08X}", PAGE_SIZE)
        lines = page.get("lines") or []
        if not lines:
            break
        pages += 1
        for line in lines:
            if visited >= max_instructions or len(candidates) >= max_candidates:
                break
            visited += 1
            instruction = str(line.get("instruction") or "")
            size = int(line.get("size") or 0) or 1
            line_address = int(normalize_olly_address(line.get("address") or address), 16)

            if CALL_MNEMONIC.match(instruction.strip()):
                target = jump_target(instruction.replace("CALL", "JMP", 1))
                attach_push = next(
                    (
                        entry
                        for entry in reversed(window)
                        if entry["immediate"] == DLL_PROCESS_ATTACH
                    ),
                    None,
                )
                if attach_push is not None:
                    candidates.append(
                        {
                            "dllmain": f"0x{target:08X}" if target is not None else None,
                            "via": "loader-startup call with fdwReason=1",
                            "call_address": f"0x{line_address:08X}",
                            "call_instruction": instruction,
                            "attach_push": attach_push,
                            "note": None
                            if target is not None
                            else "indirect call; step into it to land on DllMain",
                        }
                    )

            window.append(
                {
                    "address": f"0x{line_address:08X}",
                    "instruction": instruction,
                    "immediate": push_immediate(instruction),
                }
            )
            if len(window) > CALL_LOOKBACK:
                window.pop(0)
            address = line_address + size

    for candidate in candidates:
        if candidate.get("dllmain"):
            listing = disassemble.read_disasm(candidate["dllmain"], DLLMAIN_WINDOW)
            candidate["prologue"] = listing.get("lines", [])

    return {
        "ok": True,
        "start": f"0x{int(normalize_olly_address(start), 16):08X}",
        "instructions_scanned": visited,
        "candidates": candidates,
        "truncated": visited >= max_instructions,
    }


def dllmain_plan(
    disassemble: Disassembler,
    start: str | int | None = None,
    max_instructions: int = 4000,
) -> dict[str, Any]:
    scan = scan_dllmain(disassemble, start=start, max_instructions=max_instructions)
    resolved = [entry for entry in scan["candidates"] if entry.get("dllmain")]
    chosen = resolved[0] if resolved else (scan["candidates"][0] if scan["candidates"] else None)
    if chosen is None:
        return {
            "ok": False,
            "error": "no loader-startup call carrying fdwReason=1 was found",
            "scan": scan,
            "next": [
                "pause inside the DLL's startup routine, not the packer stub",
                "raise max_instructions, or pass start= with the startup address",
                "a hand-written DLL may export DllMain or use a different CRT",
            ],
        }
    return {
        "ok": True,
        "dllmain": chosen.get("dllmain"),
        "candidate": chosen,
        "scan": scan,
        "steps": [
            "breakpoint the reported call and step into it (F7) to land on DllMain",
            "arguments on the stack are hinst, fdwReason, reserved",
            "in a packed DLL the stub's tail jump lands on the startup routine first",
            "after dumping, re-run the same scan on the unpacked image to confirm",
        ],
    }


def find_entry(
    pe_report: dict[str, Any] | None,
    disassemble: Disassembler,
    start: str | int | None = None,
) -> dict[str, Any]:
    """Entry-point workflow that branches on the PE characteristics."""
    is_dll = bool((pe_report or {}).get("is_dll"))
    if is_dll:
        plan = dllmain_plan(disassemble, start=start)
        return {"ok": plan.get("ok"), "kind": "dll", "entry": "DllMain", **plan}
    plan = plan_unpack(disassemble, start=start)
    if not plan.get("ok") and pe_report:
        protected = vmp_plan(pe_report)
        if protected["packer"]:
            return {
                "ok": True,
                "kind": "exe",
                "entry": "OEP (VMProtect)",
                "strategy": "vmp",
                "stub_scan": plan,
                **protected,
            }
    return {"ok": plan.get("ok"), "kind": "exe", "entry": "OEP", **plan}


# ---------------------------------------------------------------------------
# VMProtect layout plan
# ---------------------------------------------------------------------------

HARDWARE_BREAKPOINT_SLOTS = 4


def _section_end(section: dict[str, Any]) -> int:
    return section["virtual_address"] + max(section["virtual_size"], section["raw_size"])


def vmp_plan(pe_report: dict[str, Any]) -> dict[str, Any]:
    """Describe the VMProtect layout as addresses, with no guessing.

    VMProtect does not end its stub with ``POPAD``/``JMP``: the original image
    is decompressed by a loader that resolves imports and then transfers control
    through computed jumps. A ``POPAD`` scan therefore returns nothing, which is
    expected rather than a failure. This plan reports the sections and callbacks
    the analyst needs to set breakpoints on, computed from the PE itself.
    """
    families = pe_report.get("section_families") or []
    vm_families = [
        family for family in families if (family.get("packer") == "VMProtect")
    ]
    sections = pe_report.get("sections") or []
    image_base = int(str(pe_report.get("image_base") or "0x0"), 16)

    vm_names: set[str] = set()
    for family in vm_families:
        vm_names.update(family["sections"])

    code_sections = [
        section
        for section in sections
        if section.get("executable") and section["name"] not in vm_names
    ]
    vm_sections = [section for section in sections if section["name"] in vm_names]

    breakpoint_targets = [
        {
            "section": section["name"],
            "address": f"0x{image_base + section['virtual_address']:08X}",
        }
        for section in code_sections
    ][:HARDWARE_BREAKPOINT_SLOTS]

    return {
        "ok": True,
        "packer": "VMProtect" if vm_families else None,
        "vm_sections": [
            {
                "name": section["name"],
                "address": f"0x{image_base + section['virtual_address']:08X}",
                "end": f"0x{image_base + _section_end(section):08X}",
                "executable": bool(section.get("executable")),
                "writable": bool(section.get("writable")),
                "entropy": section.get("entropy"),
            }
            for section in vm_sections
        ],
        "original_code_sections": [
            {
                "name": section["name"],
                "address": f"0x{image_base + section['virtual_address']:08X}",
                "end": f"0x{image_base + _section_end(section):08X}",
            }
            for section in code_sections
        ],
        "hardware_breakpoints": breakpoint_targets,
        "tls_callbacks": pe_report.get("tls_callbacks") or [],
        "interpreter_scan": {
            "expected": "no POPAD/JMP candidate",
            "reason": (
                "VMProtect hands control to the original image from its loader, "
                "not through a POPAD epilogue"
            ),
        },
        "steps": [
            "pe_inspect the file first: the last generated section holds the VM code",
            "breakpoint every TLS callback before the entry point; VM code can run there",
            "set hardware execute breakpoints on the original code sections listed above",
            "run, then follow the first stop that is not inside a VM section",
            "confirm guess-free: olly_lookup_address at the stop names the module and section",
            "do not trust a POPAD hit inside a VM section; it is VM bytecode, not a stub tail",
            "after the dump, expect CRC checks against the original sections to fire",
            "run Scylla on the dump to rebuild the IAT the loader built at runtime",
        ],
        "notes": [
            "VMProtect 3.x rewrites the section base name; a randomised family is still it",
            "the packer is LZMA level 9 with a 16 MiB dictionary, so entropy near 8 is normal",
            "the entry point is moved into the generated section, so EP is never the OEP",
            "debug builds of the protector may fill erased regions with 0xCC",
        ],
    }

