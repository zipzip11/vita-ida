"""The loadable segments of a module, laid out at their link-time addresses.

This is what memory looks like right after the segments are copied in and before
any relocation: each PT_LOAD segment holds its file bytes followed by zeroes up to
p_memsz. Everything that reads module structures by virtual address goes through
here, so the parsers never deal with file offsets.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .elf import ElfFile


class AddressError(ValueError):
    """An address that no loaded segment covers."""


@dataclass
class LoadedSegment:
    index: int  # program header index; relocations refer to segments by this number
    vaddr: int
    data: bytearray  # p_memsz bytes

    @property
    def end(self) -> int:
        return self.vaddr + len(self.data)

    def __contains__(self, address: int) -> bool:
        return self.vaddr <= address < self.end


class Image:
    def __init__(self, elf: ElfFile):
        self.segments: dict[int, LoadedSegment] = {}
        for header in elf.load_segments:
            data = bytearray(header.memsz)
            data[:header.filesz] = elf.segment_data(header)
            self.segments[header.index] = LoadedSegment(header.index, header.vaddr, data)

    def segment(self, index: int) -> LoadedSegment:
        try:
            return self.segments[index]
        except KeyError:
            raise AddressError(f"segment {index} is not a loaded segment") from None

    def segment_at(self, address: int) -> LoadedSegment | None:
        for segment in self.segments.values():
            if address in segment:
                return segment
        return None

    def contains(self, address: int, size: int = 1) -> bool:
        segment = self.segment_at(address)
        return segment is not None and address + size <= segment.end

    def _locate(self, address: int, size: int) -> tuple[LoadedSegment, int]:
        segment = self.segment_at(address)
        if segment is None or address + size > segment.end:
            raise AddressError(f"0x{address:08X} (+{size}) is outside the loaded segments")
        return segment, address - segment.vaddr

    def read(self, address: int, size: int) -> bytes:
        segment, offset = self._locate(address, size)
        return bytes(segment.data[offset:offset + size])

    def write(self, address: int, data: bytes) -> None:
        segment, offset = self._locate(address, len(data))
        segment.data[offset:offset + len(data)] = data

    def u8(self, address: int) -> int:
        return self.read(address, 1)[0]

    def u16(self, address: int) -> int:
        return struct.unpack("<H", self.read(address, 2))[0]

    def u32(self, address: int) -> int:
        return struct.unpack("<I", self.read(address, 4))[0]

    def u32_array(self, address: int, count: int) -> list[int]:
        if count == 0:
            return []
        return list(struct.unpack(f"<{count}I", self.read(address, 4 * count)))

    def write_u32(self, address: int, value: int) -> None:
        self.write(address, struct.pack("<I", value & 0xFFFFFFFF))

    def unpack(self, fmt: str, address: int) -> tuple:
        return struct.unpack(fmt, self.read(address, struct.calcsize(fmt)))

    def cstring(self, address: int, limit: int = 256) -> str:
        segment, offset = self._locate(address, 1)
        raw = bytes(segment.data[offset:offset + limit])
        return raw.split(b"\0", 1)[0].decode("ascii", errors="replace")
