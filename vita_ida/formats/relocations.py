"""SCE relocations: decoding the compact PT_SCE_RELA format and applying ARM relocations.

A PT_SCE_RELA segment is a stream of variable-size entries. The low 4 bits of the
first word give the entry's format. Formats 0 and 1 are complete entries; the other
formats reuse state left behind by earlier entries (patch segment, offset, symbol,
addend, relocation types), which keeps the table small.

All addresses produced here are link-time addresses (the p_vaddr values), so a
relocation's target is simply where the patched site points when the module is
loaded at its preferred base.

References:
  * Vita3K, vita3k/kernel/src/relocation.cpp (all formats, the order of state updates)
  * vita-toolchain, src/sce-elf.h (formats 0 and 1, which vita-elf-create emits)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

from .image import Image

ABSOLUTE_SEGMENT = 0xF  # a symbol segment of 15 means "no segment": the addend is the value


class RelocType(IntEnum):
    """ARM ELF relocation codes used by the Vita (plus RBASE)."""

    NONE = 0
    ABS32 = 2
    REL32 = 3
    ABS8 = 8
    THM_CALL = 10
    CALL = 28
    JUMP24 = 29
    TARGET1 = 38
    V4BX = 40
    TARGET2 = 41
    PREL31 = 42
    MOVW_ABS_NC = 43
    MOVT_ABS = 44
    THM_MOVW_ABS_NC = 47
    THM_MOVT_ABS = 48
    RBASE = 255


# Relocations that leave the patched site unchanged.
NO_OP_TYPES = {RelocType.NONE, RelocType.V4BX, RelocType.RBASE}


class RelocationError(ValueError):
    pass


@dataclass(frozen=True)
class Relocation:
    address: int  # the site that gets patched
    type: int  # a RelocType value (kept as int so unknown codes survive)
    symbol_segment: int | None  # segment the target belongs to; None for an absolute value
    target: int  # S + A: the address (or value) the site refers to

    @property
    def type_name(self) -> str:
        try:
            return "R_ARM_" + RelocType(self.type).name
        except ValueError:
            return f"R_ARM_{self.type}"


@dataclass(frozen=True)
class SymbolReference:
    """A use of an imported symbol, from an import's reference table.

    When the symbol's address is known, the site at ``address`` is patched with
    relocation ``type`` and target ``symbol address + addend``.
    """

    address: int
    type: int
    addend: int


def _bits(value: int, start: int, width: int) -> int:
    return (value >> start) & ((1 << width) - 1)


def _word(data: bytes, position: int) -> int:
    if position + 4 > len(data):
        raise RelocationError(f"relocation entry at 0x{position:X} is truncated")
    return struct.unpack_from("<I", data, position)[0]


class _Decoder:
    """Walks a PT_SCE_RELA stream, keeping the state that the short formats reuse."""

    def __init__(self, image: Image):
        self.image = image
        self.relocations: list[Relocation] = []

        # Where the current run of relocations patches: set by formats 0 and 1.
        self.patch_base = 0
        self.offset = 0
        # What they point at, and how: set by formats 0 to 3 (6 to 9 set them too).
        self.symbol_segment: int | None = None
        self.symbol_base = 0
        self.addend = 0
        self.type = RelocType.NONE
        self.type2 = RelocType.NONE

    # -- helpers ---------------------------------------------------------------------

    def _set_symbol(self, segment_index: int) -> None:
        if segment_index == ABSOLUTE_SEGMENT:
            self.symbol_segment, self.symbol_base = None, 0
        else:
            self.symbol_segment = segment_index
            self.symbol_base = self.image.segment(segment_index).vaddr

    def _emit(self, address: int, reloc_type: int) -> None:
        if reloc_type == RelocType.NONE:
            return
        target = (self.symbol_base + self.addend) & 0xFFFFFFFF
        self.relocations.append(Relocation(address, reloc_type, self.symbol_segment, target))

    @property
    def _site(self) -> int:
        return self.patch_base + self.offset

    def _emit_pointer(self) -> None:
        """Formats 6 to 9: an R_ARM_ABS32 whose target is the value already stored at the site.

        The target segment is the one containing that value; a value outside every
        segment is treated as absolute.
        """
        value = self.image.u32(self._site)
        segment = self.image.segment_at(value)
        if segment is None:
            self.symbol_segment, self.symbol_base, self.addend = None, 0, value
        else:
            self.symbol_segment, self.symbol_base = segment.index, segment.vaddr
            self.addend = value - segment.vaddr
        self.type, self.type2 = RelocType.ABS32, RelocType.NONE
        self._emit(self._site, self.type)

    # -- formats ---------------------------------------------------------------------
    # Each returns the size of the entry in bytes.

    def _format0(self, data: bytes, position: int, word: int) -> int:
        """Long entry, 12 bytes: two relocation types for one target, explicit addend and offset.

        word0: format:4 symbol_segment:4 type:8 patch_segment:4 type2:8 dist2:4
        word1: addend   word2: offset
        The second relocation (if type2 is not NONE) patches dist2 * 2 bytes further on.
        """
        self._set_symbol(_bits(word, 4, 4))
        self.type = _bits(word, 8, 8)
        self.patch_base = self.image.segment(_bits(word, 16, 4)).vaddr
        self.type2 = _bits(word, 20, 8)
        dist2 = _bits(word, 28, 4) * 2
        self.addend = _word(data, position + 4)
        self.offset = _word(data, position + 8)

        self._emit(self._site, self.type)
        self._emit(self._site + dist2, self.type2)
        return 12

    def _format1(self, data: bytes, position: int, word: int) -> int:
        """Short entry, 8 bytes: one relocation with a 22-bit offset and a 22-bit addend.

        word0: format:4 symbol_segment:4 type:8 patch_segment:4 offset_lo:12
        word1: offset_hi:10 addend:22

        vita-toolchain's sce-elf.h declares word1 as offset_hi:20 addend:12, but it never
        emits this format; on retail kernel modules that split gives offsets far outside
        the module, while 10/22 (as in Vita3K) lands on the right sites.
        """
        word1 = _word(data, position + 4)
        self._set_symbol(_bits(word, 4, 4))
        self.type = _bits(word, 8, 8)
        self.type2 = RelocType.NONE
        self.patch_base = self.image.segment(_bits(word, 16, 4)).vaddr
        self.offset = _bits(word, 20, 12) | (_bits(word1, 0, 10) << 12)
        self.addend = _bits(word1, 10, 22)

        self._emit(self._site, self.type)
        return 8

    def _format2(self, data: bytes, position: int, word: int) -> int:
        """8 bytes: same patch segment, offset advanced by up to 64 KiB, new symbol and type.

        word0: format:4 symbol_segment:4 type:8 offset_delta:16
        word1: addend
        """
        self._set_symbol(_bits(word, 4, 4))
        self.type = _bits(word, 8, 8)
        self.type2 = RelocType.NONE
        self.offset += _bits(word, 16, 16)
        self.addend = _word(data, position + 4)

        self._emit(self._site, self.type)
        return 8

    def _format3(self, data: bytes, position: int, word: int) -> int:
        """8 bytes: a MOVW/MOVT pair (ARM or Thumb) loading one address.

        word0: format:4 symbol_segment:4 thumb:1 offset_delta:18 dist2:5
        word1: addend:22
        The MOVT is dist2 bytes after the MOVW.
        """
        word1 = _word(data, position + 4)
        self._set_symbol(_bits(word, 4, 4))
        if _bits(word, 8, 1):
            self.type, self.type2 = RelocType.THM_MOVW_ABS_NC, RelocType.THM_MOVT_ABS
        else:
            self.type, self.type2 = RelocType.MOVW_ABS_NC, RelocType.MOVT_ABS
        self.offset += _bits(word, 9, 18)
        dist2 = _bits(word, 27, 5)
        self.addend = _bits(word1, 0, 22)

        self._emit(self._site, self.type)
        self._emit(self._site + dist2, self.type2)
        return 8

    def _format4(self, data: bytes, position: int, word: int) -> int:
        """4 bytes: repeat the previous relocation pair at a new offset.

        word0: format:4 offset_delta:23 dist2:5
        """
        self.offset += _bits(word, 4, 23)
        dist2 = _bits(word, 27, 5)

        self._emit(self._site, self.type)
        self._emit(self._site + dist2, self.type2)
        return 4

    def _format5(self, data: bytes, position: int, word: int) -> int:
        """4 bytes: repeat the previous relocation pair at two new, close offsets.

        word0: format:4 dist1:9 dist2:5 dist3:9 dist4:5
        """
        self.offset += _bits(word, 4, 9)
        self._emit(self._site, self.type)
        self._emit(self._site + _bits(word, 13, 5), self.type2)

        self.offset += _bits(word, 18, 9)
        self._emit(self._site, self.type)
        self._emit(self._site + _bits(word, 27, 5), self.type2)
        return 4

    def _format6(self, data: bytes, position: int, word: int) -> int:
        """4 bytes: one pointer (R_ARM_ABS32) at a new offset.

        word0: format:4 offset_delta:28
        """
        self.offset += _bits(word, 4, 28)
        self._emit_pointer()
        return 4

    def _format7_8_9(self, data: bytes, position: int, word: int) -> int:
        """4 bytes: several pointers (R_ARM_ABS32) close to each other.

        The 28 bits after the format are a list of offset deltas counted in words:
        format 7 has four 7-bit deltas, format 8 seven 4-bit ones, format 9 fourteen
        2-bit ones. The list ends at the first delta after which all bits are zero.
        """
        width = {7: 7, 8: 4, 9: 2}[word & 0xF]
        deltas = word >> 4
        while True:
            self.offset += (deltas & ((1 << width) - 1)) * 4
            self._emit_pointer()
            deltas >>= width
            if not deltas:
                break
        return 4

    def decode(self, data: bytes) -> list[Relocation]:
        formats = {
            0: self._format0, 1: self._format1, 2: self._format2, 3: self._format3,
            4: self._format4, 5: self._format5, 6: self._format6,
            7: self._format7_8_9, 8: self._format7_8_9, 9: self._format7_8_9,
        }
        position = 0
        while position < len(data):
            word = _word(data, position)
            handler = formats.get(word & 0xF)
            if handler is None:
                raise RelocationError(f"unknown relocation format {word & 0xF} at 0x{position:X}")
            position += handler(data, position, word)
        return self.relocations


def decode_relocations(data: bytes, image: Image) -> list[Relocation]:
    """Decode the contents of a PT_SCE_RELA segment."""
    return _Decoder(image).decode(data)


# -- import reference tables ----------------------------------------------------------

def decode_reference_table(image: Image, address: int) -> list[SymbolReference]:
    """Decode the table listing where a module uses an imported symbol.

    Variable imports point at such a table, and so can the 4th word of a function
    import stub (for code that takes the stub's address). The table starts with a
    header word whose bits 4..27 give the table size in bytes, header included.
    Entries use two formats of their own:

      format 1, 8 bytes:  format:4 patch_segment:4 type:8 addend:16 | offset
      format 2, 12 bytes: format:4 patch_segment:4 type:8 unused:16 | offset | addend
    """
    header = image.u32(address)
    size = _bits(header, 4, 24)
    if _bits(header, 0, 4) or _bits(header, 28, 4):
        raise RelocationError(f"reference table at 0x{address:08X} has an unexpected header 0x{header:08X}")

    references = []
    position, end = address + 4, address + size
    while position < end:
        word = image.u32(position)
        entry_format = word & 0xF
        patch_base = image.segment(_bits(word, 4, 4)).vaddr
        reloc_type = _bits(word, 8, 8)
        offset = image.u32(position + 4)
        if entry_format == 1:
            addend = _bits(word, 16, 16)
            position += 8
        elif entry_format == 2:
            addend = image.u32(position + 8)
            position += 12
        else:
            raise RelocationError(
                f"reference table at 0x{address:08X}: unknown entry format {entry_format}")
        references.append(SymbolReference(patch_base + offset, reloc_type, addend))

    if position != end:
        raise RelocationError(f"reference table at 0x{address:08X} overruns its size")
    return references


# -- applying relocations -------------------------------------------------------------

def _thumb_halfwords(word: int) -> tuple[int, int]:
    """A 32-bit Thumb instruction stored little-endian: first halfword in the low bits."""
    return word & 0xFFFF, word >> 16


def _encode_arm_mov(word: int, imm16: int) -> int:
    return (word & 0xFFF0F000) | ((imm16 & 0xF000) << 4) | (imm16 & 0x0FFF)


def _encode_thumb_mov(word: int, imm16: int) -> int:
    upper, lower = _thumb_halfwords(word)
    upper = (upper & 0xFBF0) | ((imm16 >> 12) & 0xF) | (((imm16 >> 11) & 1) << 10)
    lower = (lower & 0x8F00) | (imm16 & 0xFF) | (((imm16 >> 8) & 7) << 12)
    return upper | (lower << 16)


def _encode_thumb_call(word: int, displacement: int) -> int:
    upper, lower = _thumb_halfwords(word)
    sign = (displacement >> 24) & 1
    i1 = (displacement >> 23) & 1
    i2 = (displacement >> 22) & 1
    j1 = (1 - i1) ^ sign
    j2 = (1 - i2) ^ sign
    upper = (upper & 0xF800) | (sign << 10) | ((displacement >> 12) & 0x3FF)
    lower = (lower & 0xD000) | (j1 << 13) | (j2 << 11) | ((displacement >> 1) & 0x7FF)
    return upper | (lower << 16)


def relocated_word(reloc_type: int, site: int, target: int, word: int) -> int:
    """The new 32-bit value of the site after applying a relocation.

    ``word`` is the current value (instruction bits outside the immediate are kept).
    For R_ARM_ABS8 only the low byte matters. Raises RelocationError for codes the
    Vita does not use.
    """
    if reloc_type in NO_OP_TYPES:
        return word
    if reloc_type in (RelocType.ABS32, RelocType.TARGET1):
        return target & 0xFFFFFFFF
    if reloc_type in (RelocType.REL32, RelocType.TARGET2):
        return (target - site) & 0xFFFFFFFF
    if reloc_type == RelocType.ABS8:
        return (word & 0xFFFFFF00) | (target & 0xFF)
    if reloc_type == RelocType.PREL31:
        return (word & 0x80000000) | ((target - site) & 0x7FFFFFFF)
    if reloc_type in (RelocType.CALL, RelocType.JUMP24):
        return (word & 0xFF000000) | (((target - site) >> 2) & 0x00FFFFFF)
    if reloc_type == RelocType.THM_CALL:
        return _encode_thumb_call(word, (target - site) & 0xFFFFFFFF)
    if reloc_type == RelocType.MOVW_ABS_NC:
        return _encode_arm_mov(word, target & 0xFFFF)
    if reloc_type == RelocType.MOVT_ABS:
        return _encode_arm_mov(word, (target >> 16) & 0xFFFF)
    if reloc_type == RelocType.THM_MOVW_ABS_NC:
        return _encode_thumb_mov(word, target & 0xFFFF)
    if reloc_type == RelocType.THM_MOVT_ABS:
        return _encode_thumb_mov(word, (target >> 16) & 0xFFFF)
    raise RelocationError(f"unsupported relocation type {reloc_type}")


def apply_relocation(image: Image, reloc_type: int, site: int, target: int) -> None:
    if reloc_type in NO_OP_TYPES:
        return
    if reloc_type == RelocType.ABS8:
        image.write(site, bytes([target & 0xFF]))
        return
    image.write_u32(site, relocated_word(reloc_type, site, target, image.u32(site)))
