"""SELF extraction, module structures and NID lookup, on a VitaSDK-built homebrew."""

from __future__ import annotations

import pytest

from vita_ida.formats.elf import ElfError, ElfFile, ElfType, is_vita_elf
from vita_ida.formats.module import WellKnownNid, load_module
from vita_ida.formats.self import SelfEncryptedError, SelfFile, is_self, self_to_elf
from vita_ida.nids import NidDatabase


def test_self_to_elf_gives_back_the_packed_segments(homebrew):
    """vita-make-fself compresses each segment of the velf; extraction must undo it exactly."""
    fself = homebrew["fself"].read_bytes()
    assert is_self(fself) and not is_vita_elf(fself)
    extracted = ElfFile(self_to_elf(fself))
    original = ElfFile(homebrew["velf"].read_bytes())
    # vita-make-fself stores a header with different e_flags, and sections are dropped.
    assert (extracted.header.type, extracted.header.entry) == (original.header.type, original.header.entry)
    assert extracted.segments == original.segments

    # vita-make-fself also fills in the module NID (module info + 0x34) as it packs.
    nid_offset = original.header.module_info_offset + 0x34
    for ours, theirs in zip(extracted.segments, original.segments):
        expected = bytearray(original.segment_data(theirs))
        if theirs.index == original.header.module_info_segment:
            expected[nid_offset:nid_offset + 4] = extracted.segment_data(ours)[nid_offset:nid_offset + 4]
        assert extracted.segment_data(ours) == bytes(expected)


def test_encrypted_self_is_refused(homebrew):
    data = bytearray(homebrew["fself"].read_bytes())
    assert not SelfFile(bytes(data)).is_encrypted
    # Mark segment 0 encrypted: the encryption field is the 4th u64 of its segment info.
    info_offset = int.from_bytes(data[0x58:0x60], "little")
    data[info_offset + 24:info_offset + 32] = (1).to_bytes(8, "little")
    assert SelfFile(bytes(data)).is_encrypted
    with pytest.raises(SelfEncryptedError):
        self_to_elf(bytes(data))


def test_homebrew_module_structures(homebrew):
    module = load_module(homebrew["fself"].read_bytes())
    assert module.elf.type == ElfType.SCE_RELEXEC
    assert module.module_info.name == "hello.elf"
    assert "SceLibKernel" in {library.name for library in module.imports}
    start = module.main_export_symbol(WellKnownNid.MODULE_START)
    assert start is not None and start.is_thumb and module.image.contains(start.address)
    assert not module.warnings


def test_rejects_other_files():
    assert not is_vita_elf(b"MZ" + bytes(100))
    assert not is_self(b"\x7fELF" + bytes(100))
    with pytest.raises(ElfError):
        ElfFile(b"\x7fELF\x02\x01" + bytes(100))  # 64-bit


def test_nid_lookup():
    nids = NidDatabase.load_bundled()
    assert nids.library_name(0xBE43BB07) == "SceLibc"
    assert nids.symbol_name(0xBE43BB07, 0xE4531F85) == "_Assert"
    # Found through the global index when the library is unknown.
    assert nids.symbol_name(0x12345678, 0xE4531F85) == "_Assert"
    assert nids.symbol_name(0xBE43BB07, 0x00000001) is None
    nids.add_names({0x00000001: "my_name"})
    assert nids.symbol_name(0xBE43BB07, 0x00000001) == "my_name"
