from __future__ import annotations

import struct
from pathlib import Path

import pytest

from ollydbg_mcp.pe import inspect_pe


def build_pe(
    path: Path,
    *,
    dll: bool = False,
    section_names: tuple[str, ...] = (".text", ".data"),
    entry_section: int = 0,
    payloads: tuple[bytes, ...] | None = None,
    tls_callbacks_rva: int = 0,
    pe64: bool = False,
) -> None:
    """Write a minimal but structurally valid PE32 or PE32+ image."""
    section_count = len(section_names)
    pe_offset = 0x40
    optional_size = 240 if pe64 else 224
    section_table = pe_offset + 24 + optional_size
    headers_size = section_table + section_count * 40
    headers_size = (headers_size + 0x1FF) & ~0x1FF

    image_base = 0x140000000 if pe64 else 0x400000
    raw_pointer = headers_size
    sections = []
    body = bytearray()
    for index, name in enumerate(section_names):
        payload = (payloads[index] if payloads and index < len(payloads) else b"\x90" * 0x200)
        virtual_address = 0x1000 * (index + 1)
        sections.append((name, virtual_address, len(payload), raw_pointer, len(payload)))
        body += payload
        raw_pointer += (len(payload) + 0x1FF) & ~0x1FF

    characteristics = 0x0102 | (0x2000 if dll else 0)
    entry_rva = sections[entry_section][1]

    blob = bytearray(headers_size)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, pe_offset)
    blob[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", blob, pe_offset + 4, 0x8664 if pe64 else 0x14C,
                     section_count, 0, 0, 0, optional_size, characteristics)

    optional = pe_offset + 24
    struct.pack_into("<H", blob, optional, 0x20B if pe64 else 0x10B)
    struct.pack_into("<I", blob, optional + 16, entry_rva)
    if pe64:
        struct.pack_into("<Q", blob, optional + 24, image_base)
    else:
        struct.pack_into("<I", blob, optional + 28, image_base)
    struct.pack_into("<H", blob, optional + 68, 3)
    directories = optional + (112 if pe64 else 96)

    for index, (name, virtual_address, virtual_size, raw, raw_size) in enumerate(sections):
        base = section_table + index * 40
        encoded = name.encode("ascii")[:8].ljust(8, b"\x00")
        blob[base : base + 8] = encoded
        struct.pack_into("<IIII", blob, base + 8, virtual_size, virtual_address, raw_size, raw)
        struct.pack_into("<I", blob, base + 36, 0x60000020)

    blob[directories : directories + 8] = b"\x00" * 8
    if tls_callbacks_rva:
        struct.pack_into("<I", blob, directories + 9 * 8, tls_callbacks_rva)
    blob += body
    path.write_bytes(bytes(blob))


def test_inspect_reports_sections_and_entry(tmp_path: Path) -> None:
    target = tmp_path / "sample.exe"
    build_pe(target)

    report = inspect_pe(target)

    assert report["ok"] is True
    assert report["is_64bit"] is False
    assert report["is_dll"] is False
    assert report["entry_va"] == "0x00401000"
    assert [section["name"] for section in report["sections"]] == [".text", ".data"]
    assert report["likely_packed"] is False


def test_pe32_plus_image_base_is_read_from_the_wide_field(tmp_path: Path) -> None:
    # PE32+ drops BaseOfData, so ImageBase moves from +28 (4 bytes) to +24 (8 bytes).
    # Reading +28 on a PE32+ image yields SectionAlignment/FileAlignment instead.
    target = tmp_path / "sample64.exe"
    build_pe(target, pe64=True)

    report = inspect_pe(target)

    assert report["is_64bit"] is True
    assert report["image_base"] == "0x0000000140000000"
    assert report["entry_va"] == "0x0000000140001000"


def test_dll_flag_is_reported(tmp_path: Path) -> None:
    target = tmp_path / "sample.dll"
    build_pe(target, dll=True)

    assert inspect_pe(target)["is_dll"] is True


def test_packer_section_name_raises_a_hint(tmp_path: Path) -> None:
    target = tmp_path / "packed.exe"
    build_pe(target, section_names=("UPX0", "UPX1"))

    report = inspect_pe(target)

    kinds = {hint["kind"] for hint in report["packer_hints"]}
    assert "section-name" in kinds
    assert report["likely_packed"] is True


def test_high_entropy_entry_section_is_flagged(tmp_path: Path) -> None:
    target = tmp_path / "compressed.exe"
    random_payload = bytes((index * 137 + 11) % 256 for index in range(0x1000))
    build_pe(target, payloads=(random_payload, b"\x00" * 4))

    report = inspect_pe(target)

    assert report["sections"][0]["entropy"] > 7.0
    kinds = {hint["kind"] for hint in report["packer_hints"]}
    assert "entropy" in kinds


def test_rejects_non_pe_files(tmp_path: Path) -> None:
    target = tmp_path / "not-pe.bin"
    target.write_bytes(b"NOPE" * 32)

    with pytest.raises(Exception, match="MZ header"):
        inspect_pe(target)


def test_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(Exception, match="cannot stat"):
        inspect_pe(tmp_path / "absent.exe")


def test_vmprotect_section_trio_is_reported_as_a_family(tmp_path: Path) -> None:
    target = tmp_path / "protected.exe"
    build_pe(target, section_names=(".vmp0", ".vmp1", ".vmp2"), entry_section=2)

    report = inspect_pe(target)

    family = report["section_families"][0]
    assert family["base"] == ".vmp"
    assert family["packer"] == "VMProtect"
    assert family["sections"] == [".vmp0", ".vmp1", ".vmp2"]
    assert family["last_executable"] is True
    assert report["likely_packed"] is True


def test_randomised_section_names_are_flagged_medium_confidence(tmp_path: Path) -> None:
    target = tmp_path / "template.exe"
    build_pe(target, section_names=(".aBc0", ".aBc1"), entry_section=1)

    report = inspect_pe(target)

    family = report["section_families"][0]
    assert family["base"] == ".aBc"
    assert family["packer"] is None
    assert report["likely_packed"] is False
    assert any(hint["kind"] == "section-family" for hint in report["packer_hints"])


def test_tls_callbacks_are_parsed_from_the_directory(tmp_path: Path) -> None:
    target = tmp_path / "tls.exe"
    second = bytearray(0x100)
    struct.pack_into("<I", second, 12, 0x00402040)
    struct.pack_into("<II", second, 0x40, 0x00401234, 0)
    build_pe(
        target,
        payloads=(b"\x90" * 0x200, bytes(second)),
        tls_callbacks_rva=0x2000,
    )

    report = inspect_pe(target)

    assert report["tls_callbacks"] == ["0x00401234"]


def test_overlay_size_is_measured_past_the_last_section(tmp_path: Path) -> None:
    target = tmp_path / "overlay.exe"
    build_pe(target)
    with target.open("ab") as handle:
        handle.write(b"OV" * 16)

    assert inspect_pe(target)["overlay_size"] == 32
