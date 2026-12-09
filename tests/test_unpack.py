from __future__ import annotations

from typing import Any

import pytest

from ollydbg_mcp.unpack import (
    dllmain_plan,
    find_entry,
    jump_target,
    plan_unpack,
    push_immediate,
    scan_dllmain,
    scan_stub,
    verify_oep,
    vmp_plan,
)


class FakeDisassembler:
    """Serves a fixed instruction stream, one page at a time."""

    def __init__(self, stream: list[tuple[int, str, int]], eip: str = "0x00401000") -> None:
        self.stream = stream
        self.eip = eip
        self.reads: list[tuple[str, int]] = []

    def read_disasm(self, address: str | int, count: int = 8) -> dict[str, Any]:
        start = int(str(address), 16)
        self.reads.append((f"0x{start:08X}", count))
        lines: list[dict[str, Any]] = []
        for line_address, instruction, size in self.stream:
            if len(lines) >= count:
                break
            if line_address >= start:
                lines.append(
                    {
                        "address": f"0x{line_address:08X}",
                        "instruction": instruction,
                        "size": size,
                    }
                )
        return {"ok": True, "address": f"0x{start:08X}", "lines": lines}

    def get_eip(self) -> dict[str, Any]:
        return {"ok": True, "eip": self.eip}


def stream(*entries: tuple[int, str, int]) -> list[tuple[int, str, int]]:
    address = 0x401000
    result: list[tuple[int, str, int]] = []
    for mnemonic, size in entries:
        result.append((address, mnemonic, size))
        address += size
    return result


def test_jump_target_parses_direct_jumps() -> None:
    assert jump_target("JMP SHORT 0040124A") == 0x40124A
    assert jump_target("JMP NEAR 00401000") == 0x401000
    assert jump_target("JMP 00401334") == 0x401334


def test_jump_target_rejects_indirect_jumps() -> None:
    assert jump_target("JMP EAX") is None
    assert jump_target("JMP DWORD PTR DS:[EAX+4]") is None
    assert jump_target("CALL 00401000") is None
    assert jump_target("NOP") is None


def test_push_immediate_reads_hex_operands() -> None:
    assert push_immediate("PUSH 1") == 1
    assert push_immediate("PUSH 10") == 0x10
    assert push_immediate("PUSH EAX") is None
    assert push_immediate("PUSH DWORD PTR SS:[ESP+4]") is None


def test_scan_finds_popad_jmp_pair() -> None:
    disassembler = FakeDisassembler(
        stream(("PUSHAD", 1), ("PUSH 0", 2), ("POPAD", 1), ("JMP SHORT 0040124A", 2))
    )

    result = scan_stub(disassembler)

    assert result["ok"] is True
    assert result["candidates"][0]["oep"] == "0x0040124A"
    assert result["candidates"][0]["via"] == "popad+jmp"
    assert result["stub_markers"][0]["instruction"] == "POPAD"


def test_scan_handles_push_ret_epilogue() -> None:
    disassembler = FakeDisassembler(stream(("POPAD", 1), ("PUSH 00401000", 5), ("RET", 1)))

    result = scan_stub(disassembler)

    assert result["candidates"][0]["oep"] is None
    assert result["candidates"][0]["via"] == "popad+push/ret"


def test_scan_returns_empty_when_no_stub_marker_exists() -> None:
    disassembler = FakeDisassembler(stream(("NOP", 1), ("INT3", 1)))

    result = scan_stub(disassembler)

    assert result["candidates"] == []
    assert result["truncated"] is False


def test_plan_unpack_returns_steps_for_the_first_oep() -> None:
    disassembler = FakeDisassembler(stream(("POPAD", 1), ("JMP SHORT 0040124A", 2)))

    plan = plan_unpack(disassembler)

    assert plan["ok"] is True
    assert plan["oep"] == "0x0040124A"
    assert any("OllyDump" in step for step in plan["steps"])


def test_plan_unpack_reports_when_nothing_was_found() -> None:
    disassembler = FakeDisassembler(stream(("NOP", 1)))

    plan = plan_unpack(disassembler)

    assert plan["ok"] is False
    assert plan["next"]


def test_scan_dllmain_finds_call_carrying_process_attach() -> None:
    disassembler = FakeDisassembler(
        stream(
            ("PUSH 1000000", 5),
            ("PUSH 1", 2),
            ("PUSH 400000", 5),
            ("CALL 10001190", 5),
            ("RET 0C", 3),
        )
    )

    result = scan_dllmain(disassembler)

    assert result["ok"] is True
    assert result["candidates"][0]["dllmain"] == "0x10001190"
    assert result["candidates"][0]["via"] == "loader-startup call with fdwReason=1"


def test_scan_dllmain_ignores_calls_without_attach_reason() -> None:
    disassembler = FakeDisassembler(stream(("PUSH 2", 2), ("PUSH 400000", 5), ("CALL 10001190", 5)))

    assert scan_dllmain(disassembler)["candidates"] == []


def test_dllmain_plan_explains_how_to_land_on_dllmain() -> None:
    disassembler = FakeDisassembler(stream(("PUSH 1", 2), ("CALL 10001190", 5)))

    plan = dllmain_plan(disassembler)

    assert plan["ok"] is True
    assert plan["dllmain"] == "0x10001190"
    assert any("step into" in step for step in plan["steps"])


def test_find_entry_branches_on_pe_kind() -> None:
    exe_stream = FakeDisassembler(stream(("POPAD", 1), ("JMP SHORT 0040124A", 2)))
    dll_stream = FakeDisassembler(stream(("PUSH 1", 2), ("CALL 10001190", 5)))

    assert find_entry({"is_dll": False}, exe_stream)["kind"] == "exe"
    assert find_entry({"is_dll": True}, dll_stream)["entry"] == "DllMain"


def test_verify_oep_compares_canonical_addresses() -> None:
    disassembler = FakeDisassembler(stream(("PUSH EBP", 1)), eip="0x0040124A")

    result = verify_oep(disassembler, "40124a")

    assert result["at_oep"] is True
    assert result["eip"] == "0x0040124A"


def test_scan_requires_an_active_eip() -> None:
    class NoEip(FakeDisassembler):
        def get_eip(self) -> dict[str, Any]:
            return {"ok": False}

    with pytest.raises(Exception, match="no active EIP"):
        scan_stub(NoEip([]))


def vmp_report() -> dict[str, Any]:
    return {
        "is_dll": False,
        "image_base": "0x00400000",
        "sections": [
            {
                "name": ".text",
                "virtual_address": 0x1000,
                "virtual_size": 0x800,
                "raw_size": 0x800,
                "executable": True,
                "writable": False,
                "entropy": 6.1,
            },
            {
                "name": ".vmp0",
                "virtual_address": 0x2000,
                "virtual_size": 0x200,
                "raw_size": 0x200,
                "executable": False,
                "writable": False,
                "entropy": 7.9,
            },
            {
                "name": ".vmp2",
                "virtual_address": 0x4000,
                "virtual_size": 0x900,
                "raw_size": 0x900,
                "executable": True,
                "writable": True,
                "entropy": 7.98,
            },
        ],
        "section_families": [
            {
                "base": ".vmp",
                "packer": "VMProtect",
                "sections": [".vmp0", ".vmp2"],
                "indices": [0, 2],
                "consecutive": False,
                "last_executable": True,
            }
        ],
        "tls_callbacks": ["0x00401234"],
    }


def test_vmp_plan_separates_vm_sections_from_original_code() -> None:
    plan = vmp_plan(vmp_report())

    assert plan["ok"] is True
    assert plan["packer"] == "VMProtect"
    assert [section["name"] for section in plan["vm_sections"]] == [".vmp0", ".vmp2"]
    assert [section["name"] for section in plan["original_code_sections"]] == [".text"]
    assert plan["hardware_breakpoints"][0]["address"] == "0x00401000"
    assert plan["tls_callbacks"] == ["0x00401234"]


def test_vmp_plan_says_a_popad_scan_cannot_work() -> None:
    plan = vmp_plan(vmp_report())

    assert plan["interpreter_scan"]["expected"] == "no POPAD/JMP candidate"
    assert any("VM bytecode" in step for step in plan["steps"])


def test_vmp_plan_reports_no_packer_for_a_clean_image() -> None:
    plan = vmp_plan({"image_base": "0x00400000", "sections": [], "section_families": []})

    assert plan["packer"] is None
    assert plan["vm_sections"] == []


def test_find_entry_falls_back_to_the_vmp_plan() -> None:
    disassembler = FakeDisassembler(stream(("NOP", 1)))

    result = find_entry(vmp_report(), disassembler)

    assert result["ok"] is True
    assert result["strategy"] == "vmp"
    assert result["stub_scan"]["ok"] is False
