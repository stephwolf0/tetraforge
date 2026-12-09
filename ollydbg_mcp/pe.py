"""Static PE inspection: sections, entropy, imports and packer hints.

This is the "identify the packer" step from the classic unpacking workflow
without shipping a signature database. Entropy, section layout, entry-point
placement and the import footprint together separate a normal image from one
whose real code lives inside a compressed stub.
"""

from __future__ import annotations

import math
import struct
from pathlib import Path
from typing import Any

from .backends.base import BackendError

MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_SECTION_SAMPLE = 1024 * 1024
MAX_IMPORT_DESCRIPTORS = 512
MAX_IMPORTS = 4096

PACKER_SECTION_MARKERS = {
    "UPX0": "UPX",
    "UPX1": "UPX",
    "UPX2": "UPX",
    "UPX!": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".ASPack": "ASPack",
    ".nsp0": "NsPack",
    ".nsp1": "NsPack",
    ".nsp2": "NsPack",
    ".themida": "Themida",
    ".winlice": "WinLicense",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".vmp2": "VMProtect",
    ".enigma1": "Enigma",
    ".enigma2": "Enigma",
    ".MPRESS1": "MPRESS",
    ".MPRESS2": "MPRESS",
    ".petite": "Petite",
    ".pec": "PECompact",
    ".pec1": "PECompact",
    ".pec2": "PECompact",
    ".perplex": "Perplex",
    ".packed": "generic packer",
    "PEC2": "PEBundle",
    "pebundle": "PEBundle",
    ".boom": "The Boomerang",
    ".ccg": "CCG",
    ".charmve": "charmve",
    "BitArts": "Crunch",
    ".spack": "Simple Pack",
}

IMPORT_STUB_APIS = {
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetProcAddress",
    "VirtualAlloc",
    "VirtualProtect",
    "VirtualFree",
    "ExitProcess",
    "GetModuleHandleA",
    "GetModuleHandleW",
}

HIGH_ENTROPY_THRESHOLD = 7.2
DEFAULT_ENTROPY_THRESHOLD = 6.8


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    acc = 0.0
    for count in counts:
        if count:
            probability = count / total
            acc -= probability * math.log2(probability)
    return round(acc, 4)


def _read_cstring(blob: bytes, offset: int, limit: int = 256) -> str:
    end = blob.find(b"\x00", offset, min(len(blob), offset + limit))
    if end < 0:
        end = min(len(blob), offset + limit)
    return blob[offset:end].decode("ascii", errors="replace")


def _rva_to_offset(sections: list[dict[str, Any]], rva: int, size: int = 0) -> int | None:
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + span:
            delta = rva - start
            if delta + size > section["raw_size"] and size:
                return None
            return section["raw_pointer"] + delta
    return None


def _parse_imports(
    blob: bytes, sections: list[dict[str, Any]], import_rva: int
) -> list[dict[str, Any]]:
    if not import_rva:
        return []
    offset = _rva_to_offset(sections, import_rva)
    if offset is None or offset >= len(blob):
        return []
    imports: list[dict[str, Any]] = []
    total = 0
    for index in range(MAX_IMPORT_DESCRIPTORS):
        entry_offset = offset + index * 20
        if entry_offset + 20 > len(blob):
            break
        original_first_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", blob, entry_offset
        )
        if not (original_first_thunk or name_rva or first_thunk):
            break
        name_offset = _rva_to_offset(sections, name_rva) if name_rva else None
        dll = _read_cstring(blob, name_offset) if name_offset is not None else ""
        functions: list[str] = []
        thunk_rva = original_first_thunk or first_thunk
        thunk_offset = _rva_to_offset(sections, thunk_rva) if thunk_rva else None
        if thunk_offset is not None:
            for slot in range(1024):
                position = thunk_offset + slot * 4
                if position + 4 > len(blob) or total >= MAX_IMPORTS:
                    break
                (value,) = struct.unpack_from("<I", blob, position)
                if value == 0:
                    break
                total += 1
                if value & 0x80000000:
                    functions.append(f"#{value & 0xFFFF}")
                else:
                    hint_name = _rva_to_offset(sections, value + 2)
                    functions.append(_read_cstring(blob, hint_name) if hint_name else "?")
        imports.append({"dll": dll, "functions": functions})
        if total >= MAX_IMPORTS:
            break
    return imports


def inspect_pe(path: str | Path) -> dict[str, Any]:
    """Return a structural report for a PE32/PE32+ image.

    Reports observations only. ``packer_hints`` are heuristics derived from the
    section table, entropy and import footprint; an empty list never proves the
    image is unpacked.
    """
    target = Path(path)
    try:
        size = target.stat().st_size
    except OSError as exc:
        raise BackendError(f"cannot stat {target}: {exc}") from exc
    if size < 0x40:
        raise BackendError(f"{target} is too small to be a PE image")
    if size > MAX_FILE_BYTES:
        raise BackendError(f"{target} exceeds the supported size limit")

    blob = target.read_bytes()
    if blob[:2] != b"MZ":
        raise BackendError(f"{target} is not a PE image (missing MZ header)")

    (pe_offset,) = struct.unpack_from("<I", blob, 0x3C)
    if pe_offset + 24 > len(blob) or blob[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise BackendError(f"{target} has an invalid PE signature")

    machine, section_count, _ts, _sym, _numsym, optional_size, characteristics = struct.unpack_from(
        "<HHIIIHH", blob, pe_offset + 4
    )
    optional_offset = pe_offset + 24
    if optional_offset + 2 > len(blob):
        raise BackendError(f"{target} has a truncated optional header")
    (magic,) = struct.unpack_from("<H", blob, optional_offset)
    is_64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        raise BackendError(f"{target} has an unsupported optional header magic 0x{magic:04X}")

    entry_rva_offset = optional_offset + 16
    (entry_rva,) = struct.unpack_from("<I", blob, entry_rva_offset)
    (image_base,) = struct.unpack_from("<I" if not is_64 else "<Q", blob, optional_offset + 28)
    (subsystem,) = struct.unpack_from("<H", blob, optional_offset + 68)
    (dll_characteristics,) = struct.unpack_from("<H", blob, optional_offset + 70)
    directories_offset = optional_offset + (96 if not is_64 else 112)
    import_rva = 0
    if directories_offset + 16 <= len(blob) and optional_offset + optional_size <= len(blob):
        (import_rva,) = struct.unpack_from("<I", blob, directories_offset + 8)

    sections: list[dict[str, Any]] = []
    section_table = optional_offset + optional_size
    for index in range(min(section_count, 96)):
        base = section_table + index * 40
        if base + 40 > len(blob):
            break
        name = blob[base : base + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", blob, base + 8
        )
        (flags,) = struct.unpack_from("<I", blob, base + 36)
        sections.append(
            {
                "name": name,
                "virtual_address": virtual_address,
                "virtual_size": virtual_size,
                "raw_pointer": raw_pointer,
                "raw_size": raw_size,
                "flags": flags,
                "executable": bool(flags & 0x20000000),
                "writable": bool(flags & 0x80000000),
            }
        )

    for section in sections:
        start = section["raw_pointer"]
        available = max(0, min(section["raw_size"], len(blob) - start))
        sample = blob[start : start + min(available, MAX_SECTION_SAMPLE)]
        section["entropy"] = _entropy(sample)
        section["sampled_bytes"] = len(sample)

    imports = _parse_imports(blob, sections, import_rva)
    imported_names = {name for entry in imports for name in entry["functions"]}
    total_imports = sum(len(entry["functions"]) for entry in imports)

    entry_section = None
    for section in sections:
        span = max(section["virtual_size"], section["raw_size"])
        if section["virtual_address"] <= entry_rva < section["virtual_address"] + span:
            entry_section = section
            break

    hints: list[dict[str, Any]] = []
    for section in sections:
        marker = PACKER_SECTION_MARKERS.get(section["name"])
        if marker:
            hints.append(
                {
                    "kind": "section-name",
                    "detail": f"{section['name']} is a {marker} section marker",
                    "confidence": "high",
                }
            )

    if total_imports and total_imports <= 8 and imported_names <= IMPORT_STUB_APIS:
        hints.append(
            {
                "kind": "import-footprint",
                "detail": (
                    f"only {total_imports} imports and every one is a loader stub API; "
                    "the real import table is built at runtime"
                ),
                "confidence": "high",
            }
        )

    if total_imports == 0:
        hints.append(
            {
                "kind": "import-footprint",
                "detail": "no import directory entries; a resolved IAT is built in the stub",
                "confidence": "medium",
            }
        )

    if entry_section is not None and entry_section["entropy"] >= HIGH_ENTROPY_THRESHOLD:
        hints.append(
            {
                "kind": "entropy",
                "detail": (
                    f"entry section {entry_section['name']!r} entropy is "
                    f"{entry_section['entropy']}, consistent with compressed stub code"
                ),
                "confidence": "high",
            }
        )

    if entry_section is not None and len(sections) > 1:
        last_executable = [section for section in sections if section["executable"]]
        if last_executable and last_executable[-1] is entry_section:
            hints.append(
                {
                    "kind": "entry-placement",
                    "detail": "entry point sits in the final executable section",
                    "confidence": "medium",
                }
            )

    writable_executable = [
        section["name"] for section in sections if section["executable"] and section["writable"]
    ]
    if writable_executable:
        hints.append(
            {
                "kind": "section-flags",
                "detail": f"sections are both writable and executable: {writable_executable}",
                "confidence": "medium",
            }
        )

    high_entropy_sections = [
        section["name"]
        for section in sections
        if section["entropy"] >= DEFAULT_ENTROPY_THRESHOLD and section["sampled_bytes"] > 0
    ]

    return {
        "ok": True,
        "path": str(target),
        "size": size,
        "machine": f"0x{machine:04X}",
        "image_base": f"0x{image_base:08X}" if not is_64 else f"0x{image_base:016X}",
        "is_64bit": is_64,
        "is_dll": bool(characteristics & 0x2000),
        "characteristics": f"0x{characteristics:04X}",
        "dll_characteristics": f"0x{dll_characteristics:04X}",
        "subsystem": subsystem,
        "entry_rva": f"0x{entry_rva:08X}",
        "entry_va": f"0x{image_base + entry_rva:08X}"
        if not is_64
        else f"0x{image_base + entry_rva:016X}",
        "entry_section": entry_section["name"] if entry_section else None,
        "sections": sections,
        "imports": imports,
        "import_count": total_imports,
        "high_entropy_sections": high_entropy_sections,
        "packer_hints": hints,
        "likely_packed": any(hint["confidence"] == "high" for hint in hints),
    }
