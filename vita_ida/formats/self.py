"""PS Vita SELF container (signed ELF).

A SELF wraps an ELF file: a SCE header, an app info block, a copy of the ELF
header and program headers, and one "segment info" record per program header
saying where that segment's data is in the SELF and whether it is compressed
(zlib) or encrypted.

Retail SELFs are encrypted and cannot be read without the console's keys. SELFs
that have been decrypted on a console (for example by FAGDec or NoNpDrm-era dump
tools) and homebrew "fake" SELFs (FSELF, from vita-make-fself) are not encrypted,
and are turned back into the ELF they contain here.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

from .elf import ELF_HEADER_SIZE, PROGRAM_HEADER_SIZE, ElfError, is_vita_elf, parse_header

SCE_MAGIC = b"SCE\0"
SCE_HEADER_TYPE_SELF = 1

# struct SCE_header (vita-toolchain's self.h): magic, version, sdk_type, header_type,
# metadata_offset, then 64-bit fields up to controlinfo_size.
_SCE_HEADER = struct.Struct("<4sIHHIQQQQQQQQQQQQQ")
_SEGMENT_INFO = struct.Struct("<QQQQ")
_APP_INFO = struct.Struct("<QIIQ")

COMPRESSION_NONE = 1
COMPRESSION_ZLIB = 2
ENCRYPTION_ENCRYPTED = 1
ENCRYPTION_PLAIN = 2


class SelfError(ValueError):
    """The data is not a usable SELF file."""


class SelfEncryptedError(SelfError):
    """The SELF is still encrypted, so its ELF cannot be extracted."""


@dataclass(frozen=True)
class SegmentInfo:
    offset: int  # position of the segment data in the SELF
    length: int  # size of the (possibly compressed) data
    compression: int
    encryption: int

    @property
    def is_compressed(self) -> bool:
        return self.compression == COMPRESSION_ZLIB

    @property
    def is_encrypted(self) -> bool:
        return self.encryption == ENCRYPTION_ENCRYPTED


@dataclass(frozen=True)
class AppInfo:
    auth_id: int
    vendor_id: int
    self_type: int
    version: int


def is_self(data: bytes) -> bool:
    """Cheap check on the first bytes of a file, for the loader's accept_file."""
    if len(data) < _SCE_HEADER.size or data[:4] != SCE_MAGIC:
        return False
    header_type = struct.unpack_from("<H", data, 0x0A)[0]
    return header_type == SCE_HEADER_TYPE_SELF


class SelfFile:
    def __init__(self, data: bytes):
        if not is_self(data):
            raise SelfError("not a SELF file")
        self.data = data

        (_magic, self.version, self.sdk_type, _header_type, _metadata_offset,
         _header_length, self.elf_filesize, _self_filesize, _unknown, _self_offset,
         appinfo_offset, elf_offset, phdr_offset, _shdr_offset, section_info_offset,
         _sceversion_offset, _controlinfo_offset, _controlinfo_size) = _SCE_HEADER.unpack_from(data)

        self.app_info = AppInfo(*_APP_INFO.unpack_from(data, appinfo_offset))

        self.elf_header_bytes = data[elf_offset:elf_offset + ELF_HEADER_SIZE]
        if not is_vita_elf(self.elf_header_bytes):
            raise SelfError("the SELF does not contain a PS Vita ELF")
        self.elf_header = parse_header(self.elf_header_bytes)

        count = self.elf_header.phnum
        self.program_header_bytes = data[phdr_offset:phdr_offset + count * PROGRAM_HEADER_SIZE]
        self.segment_infos = [
            SegmentInfo(*_SEGMENT_INFO.unpack_from(data, section_info_offset + i * _SEGMENT_INFO.size))
            for i in range(count)
        ]

    @property
    def is_encrypted(self) -> bool:
        return any(info.is_encrypted and info.length for info in self.segment_infos)

    def segment_data(self, index: int, expected_size: int) -> bytes:
        info = self.segment_infos[index]
        if info.is_encrypted:
            raise SelfEncryptedError(f"segment {index} is encrypted")
        raw = self.data[info.offset:info.offset + info.length]
        data = zlib.decompress(raw) if info.is_compressed else raw
        if len(data) != expected_size:
            raise SelfError(f"segment {index} holds {len(data)} bytes, its header says {expected_size}")
        return data

    def to_elf(self) -> bytes:
        """Rebuild the ELF file: header, program headers, then each segment at its p_offset.

        Section headers are dropped (retail files have none anyway).
        """
        if self.is_encrypted:
            raise SelfEncryptedError(
                "this SELF is encrypted; decrypt it on a console first (e.g. with FAGDec)")

        header = self.elf_header
        output = bytearray(max(self.elf_filesize, header.phoff + len(self.program_header_bytes)))

        output[0:ELF_HEADER_SIZE] = self.elf_header_bytes
        # Clear e_shoff, e_shnum and e_shstrndx: no section headers are written.
        struct.pack_into("<I", output, 0x20, 0)
        struct.pack_into("<HH", output, 0x30, 0, 0)
        output[header.phoff:header.phoff + len(self.program_header_bytes)] = self.program_header_bytes

        for index in range(header.phnum):
            _type, offset, _vaddr, _paddr, filesz = struct.unpack_from(
                "<5I", self.program_header_bytes, index * PROGRAM_HEADER_SIZE)
            if not filesz:
                continue
            data = self.segment_data(index, filesz)
            if offset + filesz > len(output):
                output.extend(bytes(offset + filesz - len(output)))
            output[offset:offset + filesz] = data

        return bytes(output)


def self_to_elf(data: bytes) -> bytes:
    """Return the ELF inside a SELF. Raises SelfError (or SelfEncryptedError)."""
    try:
        return SelfFile(data).to_elf()
    except (struct.error, zlib.error, ElfError) as error:
        raise SelfError(f"damaged SELF file: {error}") from error
