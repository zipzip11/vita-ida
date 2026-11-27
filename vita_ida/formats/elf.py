"""Minimal reader for PS Vita ELF files.

Vita executables are ordinary 32-bit little-endian ARM ELF files with SCE-specific
values in a few places:

* ``e_type`` is one of the SCE executable types below.
* ``e_entry`` is not the entry point. Its top two bits select a program header and
  the low 30 bits are the offset of the module info structure inside that segment.
* Retail files have no section headers, only program headers. Relocations live in
  a program header of type ``PT_SCE_RELA``.

Only what the loader needs is parsed; section headers are ignored.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFDATA2LSB = 1
EM_ARM = 40

ELF_HEADER_SIZE = 0x34
PROGRAM_HEADER_SIZE = 0x20


class ElfType(IntEnum):
    SCE_EXEC = 0xFE00  # fixed-address executable (most game eboot.bin files)
    SCE_RELEXEC = 0xFE04  # relocatable executable: PRX modules, some eboots
    SCE_PSP2RELEXEC = 0xFFA5  # relocatable executable from early SDKs


class SegmentType(IntEnum):
    NULL = 0
    LOAD = 1
    SCE_RELA = 0x60000000  # SCE compact relocation entries
    SCE_COMMENT = 0x6FFFFF00
    SCE_VERSION = 0x6FFFFF01  # list of SDK library objects linked into the module
    ARM_EXIDX = 0x70000001
    SCE_ARMRELA = 0x700000A4  # an older relocation format (not supported)


PF_X = 1
PF_W = 2
PF_R = 4


class ElfError(ValueError):
    """The data is not a PS Vita ELF file, or is damaged."""


@dataclass(frozen=True)
class ProgramHeader:
    index: int
    type: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    flags: int
    align: int

    @property
    def is_load(self) -> bool:
        return self.type == SegmentType.LOAD

    @property
    def readable(self) -> bool:
        return bool(self.flags & PF_R)

    @property
    def writable(self) -> bool:
        return bool(self.flags & PF_W)

    @property
    def executable(self) -> bool:
        return bool(self.flags & PF_X)

    @property
    def type_name(self) -> str:
        try:
            return "PT_" + SegmentType(self.type).name
        except ValueError:
            return f"0x{self.type:08X}"


@dataclass(frozen=True)
class ElfHeader:
    type: int
    machine: int
    entry: int
    phoff: int
    shoff: int
    flags: int
    phentsize: int
    phnum: int

    @property
    def module_info_segment(self) -> int:
        """Index of the program header holding the module info structure."""
        return self.entry >> 30

    @property
    def module_info_offset(self) -> int:
        """Offset of the module info structure inside that segment."""
        return self.entry & 0x3FFFFFFF


def parse_header(data: bytes) -> ElfHeader:
    if len(data) < ELF_HEADER_SIZE or data[:4] != ELF_MAGIC:
        raise ElfError("not an ELF file")
    if data[4] != ELFCLASS32 or data[5] != ELFDATA2LSB:
        raise ElfError("not a 32-bit little-endian ELF file")

    (e_type, e_machine, _version, e_entry, e_phoff, e_shoff, e_flags,
     _ehsize, e_phentsize, e_phnum) = struct.unpack_from("<HHIIIIIHHH", data, 0x10)
    return ElfHeader(e_type, e_machine, e_entry, e_phoff, e_shoff, e_flags, e_phentsize, e_phnum)


def is_vita_elf(data: bytes) -> bool:
    """Cheap check on the first bytes of a file, for the loader's accept_file."""
    try:
        header = parse_header(data)
    except ElfError:
        return False
    return header.machine == EM_ARM and header.type in tuple(ElfType)


class ElfFile:
    """A PS Vita ELF file held in memory."""

    def __init__(self, data: bytes):
        self.data = data
        self.header = parse_header(data)
        if self.header.machine != EM_ARM:
            raise ElfError(f"not an ARM ELF file (e_machine = {self.header.machine})")
        if self.header.type not in tuple(ElfType):
            raise ElfError(f"not a PS Vita executable (e_type = 0x{self.header.type:04X})")
        if self.header.phentsize != PROGRAM_HEADER_SIZE:
            raise ElfError(f"unexpected program header size {self.header.phentsize}")
        self.segments = [self._parse_program_header(i) for i in range(self.header.phnum)]

    def _parse_program_header(self, index: int) -> ProgramHeader:
        position = self.header.phoff + index * PROGRAM_HEADER_SIZE
        if position + PROGRAM_HEADER_SIZE > len(self.data):
            raise ElfError(f"program header {index} lies outside the file")
        fields = struct.unpack_from("<8I", self.data, position)
        segment = ProgramHeader(index, *fields)
        if segment.filesz and segment.offset + segment.filesz > len(self.data):
            raise ElfError(f"segment {index} data lies outside the file")
        if segment.is_load and segment.filesz > segment.memsz:
            raise ElfError(f"segment {index} has p_filesz larger than p_memsz")
        return segment

    @property
    def type(self) -> ElfType:
        return ElfType(self.header.type)

    @property
    def is_relocatable(self) -> bool:
        return self.type != ElfType.SCE_EXEC

    @property
    def load_segments(self) -> list[ProgramHeader]:
        return [segment for segment in self.segments if segment.is_load]

    def segments_of_type(self, segment_type: int) -> list[ProgramHeader]:
        return [segment for segment in self.segments if segment.type == segment_type]

    def segment_data(self, segment: ProgramHeader) -> bytes:
        """The bytes a segment has in the file (p_filesz of them)."""
        return self.data[segment.offset:segment.offset + segment.filesz]
