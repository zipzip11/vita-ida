"""The relocation decoder and encoders.

Synthetic entries test each format exactly; the homebrew test checks a real module
against the relocations its linker produced.
"""

from __future__ import annotations

import re
import struct
import subprocess

import pytest

from helpers import check_relocations_are_identity
from vita_ida.formats.elf import ElfFile
from vita_ida.formats.image import Image
from vita_ida.formats.module import load_module
from vita_ida.formats.relocations import (RelocType, decode_reference_table, decode_relocations,
                                          relocated_word)


# -- a synthetic two-segment module for exact decoder tests ----------------------------

TEXT_BASE, DATA_BASE = 0x81000000, 0x81010000


def make_elf(text: bytes, data: bytes) -> bytes:
    """An SCE_RELEXEC with a text segment (index 0) and a data segment (index 1)."""
    phoff, phnum = 0x34, 2
    text_offset = phoff + phnum * 0x20
    data_offset = text_offset + len(text)
    header = bytearray(0x34)
    header[0:16] = b"\x7fELF\x01\x01\x01" + bytes(9)
    struct.pack_into("<HHIIIIIHHHHHH", header, 0x10, 0xFE04, 40, 1, 0, phoff, 0, 0x05000000,
                     0x34, 0x20, phnum, 0, 0, 0)
    phdrs = struct.pack("<8I", 1, text_offset, TEXT_BASE, 0, len(text), len(text), 5, 0x10)
    phdrs += struct.pack("<8I", 1, data_offset, DATA_BASE, 0, len(data), len(data), 6, 0x10)
    return bytes(header) + phdrs + text + data


def synthetic_image(data: bytes = bytes(0x100)) -> Image:
    return Image(ElfFile(make_elf(bytes(0x100), data)))


def test_format1_then_format2_reuse_the_patch_segment():
    image = synthetic_image()
    entries = struct.pack(
        "<II",
        # format 1: symbol segment 0, ABS32, patch segment 1, offset 0x20, addend 0x44
        1 | (0 << 4) | (RelocType.ABS32 << 8) | (1 << 16) | (0x20 << 20), (0x44 << 10),
    ) + struct.pack(
        "<II",
        # format 2: symbol segment 1, REL32, offset delta 0x10, addend 8
        2 | (1 << 4) | (RelocType.REL32 << 8) | (0x10 << 16), 8,
    )
    first, second = decode_relocations(entries, image)
    assert (first.address, first.type, first.symbol_segment, first.target) == \
        (DATA_BASE + 0x20, RelocType.ABS32, 0, TEXT_BASE + 0x44)
    assert (second.address, second.type, second.symbol_segment, second.target) == \
        (DATA_BASE + 0x30, RelocType.REL32, 1, DATA_BASE + 8)


def test_format0_second_relocation_is_dist2_halfwords_away():
    image = synthetic_image()
    word = (0 | (0 << 4) | (RelocType.THM_MOVW_ABS_NC << 8) | (0 << 16)
            | (RelocType.THM_MOVT_ABS << 20) | (2 << 28))
    movw, movt = decode_relocations(struct.pack("<III", word, 0x1234, 0x40), image)
    assert movw.address == TEXT_BASE + 0x40 and movt.address == TEXT_BASE + 0x44
    assert movw.target == movt.target == TEXT_BASE + 0x1234


def test_absolute_symbol_segment_gives_plain_values():
    image = synthetic_image()
    word = 1 | (0xF << 4) | (RelocType.ABS32 << 8) | (1 << 16)
    (relocation,) = decode_relocations(struct.pack("<II", word, 0x1000 << 10), image)
    assert relocation.symbol_segment is None and relocation.target == 0x1000


def test_format9_pointers_take_their_segment_from_the_stored_value():
    data = bytearray(0x100)
    struct.pack_into("<I", data, 0x08, TEXT_BASE + 0x10)   # points into text
    struct.pack_into("<I", data, 0x0C, DATA_BASE + 0x80)   # points into data
    struct.pack_into("<I", data, 0x10, 0x12345678)         # points nowhere: absolute
    image = synthetic_image(bytes(data))
    start = struct.pack("<II", 1 | (0 << 4) | (RelocType.ABS32 << 8) | (1 << 16), 0)  # patch seg 1
    # format 9: deltas (in words) 2, 1, 1 -> offsets 0x08, 0x0C, 0x10
    format9 = 9 | ((2 | (1 << 2) | (1 << 4)) << 4)
    relocations = decode_relocations(start + struct.pack("<I", format9), image)[1:]
    assert [(r.address - DATA_BASE, r.symbol_segment, r.target) for r in relocations] == [
        (0x08, 0, TEXT_BASE + 0x10), (0x0C, 1, DATA_BASE + 0x80), (0x10, None, 0x12345678)]


def test_reference_table():
    data = bytearray(0x100)
    table = struct.pack("<I", (4 + 8 + 12) << 4)
    table += struct.pack("<II", 1 | (0 << 4) | (RelocType.THM_MOVW_ABS_NC << 8) | (4 << 16), 0x40)
    table += struct.pack("<III", 2 | (1 << 4) | (RelocType.ABS32 << 8), 0x20, 0x100)
    data[0:len(table)] = table
    image = synthetic_image(bytes(data))
    references = decode_reference_table(image, DATA_BASE)
    assert [(r.address, r.type, r.addend) for r in references] == [
        (TEXT_BASE + 0x40, RelocType.THM_MOVW_ABS_NC, 4), (DATA_BASE + 0x20, RelocType.ABS32, 0x100)]


# -- encoders, against encodings produced by the GNU assembler -------------------------

def thumb(first: int, second: int) -> int:
    """A 32-bit Thumb instruction as objdump prints it, as the little-endian word in memory."""
    return first | (second << 16)


@pytest.mark.parametrize("reloc_type, site, target, empty, expected", [
    (RelocType.THM_MOVW_ABS_NC, 0, 0x00004567, thumb(0xF240, 0x0000), thumb(0xF244, 0x5067)),
    (RelocType.THM_MOVT_ABS, 0, 0x81230000, thumb(0xF2C0, 0x0300), thumb(0xF2C8, 0x1323)),
    (RelocType.MOVW_ABS_NC, 0, 0xDEADBEEF, 0xE3001000, 0xE30B1EEF),
    (RelocType.MOVT_ABS, 0, 0xDEADBEEF, 0xE3401000, 0xE34D1EAD),
    # bl from 0xC to 0x12350 and from 0x10 to -0x1F0; the addend of -4 accounts for PC + 4
    (RelocType.THM_CALL, 0x0C, 0x12350 - 4, thumb(0xF000, 0xF800), thumb(0xF012, 0xF9A0)),
    (RelocType.THM_CALL, 0x10, 0xFFFFFE10 - 4, thumb(0xF000, 0xF800), thumb(0xF7FF, 0xFEFE)),
    (RelocType.ABS32, 0, 0x81001234, 0, 0x81001234),
    (RelocType.REL32, 0x81000010, 0x81000000, 0, 0xFFFFFFF0),
    (RelocType.PREL31, 0x81000010, 0x81000000, 0x80000000, 0xFFFFFFF0),
])
def test_relocated_word(reloc_type, site, target, empty, expected):
    assert relocated_word(reloc_type, site, target, empty) == expected


# -- a real module ---------------------------------------------------------------------

def test_homebrew_relocations_match_the_linker(homebrew):
    """vita-elf-create turns the linker's relocations into SCE ones; decoding them must give
    the same sites back (it rewrites THM_JUMP24 as THM_CALL, drops relocations against
    undefined weak symbols, and adds its own for the tables it appends after the code)."""
    module = load_module(homebrew["fself"].read_bytes())
    check_relocations_are_identity(module)

    # The linker's output is a plain ET_EXEC, so read its program headers directly.
    linked = homebrew["elf"].read_bytes()
    phoff, = struct.unpack_from("<I", linked, 0x1C)
    phnum, = struct.unpack_from("<H", linked, 0x2C)
    code_end = max(vaddr + memsz for p_type, _, vaddr, _, _, memsz, flags, _ in
                   (struct.unpack_from("<8I", linked, phoff + 32 * i) for i in range(phnum))
                   if p_type == 1 and flags & 1)

    listing = subprocess.run([str(homebrew["readelf"]), "-r", "-W", str(homebrew["elf"])],
                             capture_output=True, text=True, check=True).stdout
    expected, section = set(), ""
    for line in listing.splitlines():
        if line.startswith("Relocation section"):
            section = line.split("'")[1]
        match = re.match(r"^([0-9a-f]{8})\s+[0-9a-f]{8}\s+R_ARM_(\w+)\s+([0-9a-f]{8})", line)
        if not match or section.startswith(".rel.debug") or int(match.group(3), 16) == 0:
            continue  # debug info, or an undefined weak symbol
        address = int(match.group(1), 16)
        if module.image.contains(address):
            name = "THM_CALL" if match.group(2) == "THM_JUMP24" else match.group(2)
            expected.add((address, RelocType[name]))

    decoded = {(r.address, r.type) for r in module.relocations}
    assert expected <= decoded
    assert all(address >= code_end for address, _ in decoded - expected)
