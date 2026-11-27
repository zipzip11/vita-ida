"""Creating IDA segments from the module's PT_LOAD segments, and the extern segment."""

from __future__ import annotations

import ida_bytes
import ida_loader
import ida_segment

from ..formats.elf import ProgramHeader
from ..formats.image import Image
from . import arm

# p_align -> IDA segment alignment (cosmetic: shown in the segment header).
ALIGNMENTS = {
    1: ida_segment.saRelByte, 2: ida_segment.saRelWord, 4: ida_segment.saRelDble,
    8: ida_segment.saRelQword, 16: ida_segment.saRelPara, 32: ida_segment.saRel32Bytes,
    64: ida_segment.saRel64Bytes, 128: ida_segment.saRel128Bytes, 256: ida_segment.saRelPage,
    512: ida_segment.saRel512Bytes, 1024: ida_segment.saRel1024Bytes,
    2048: ida_segment.saRel2048Bytes, 4096: ida_segment.saRel4K,
}


def add_segment(start: int, end: int, name: str, sclass: str, seg_type: int, perm: int,
                align: int = 16) -> ida_segment.segment_t:
    segment = ida_segment.segment_t()
    segment.start_ea = start
    segment.end_ea = end
    segment.sel = ida_segment.setup_selector(0)  # flat memory model: every segment has base 0
    segment.bitness = 1  # 32-bit
    segment.type = seg_type
    segment.perm = perm
    segment.align = ALIGNMENTS.get(align, ida_segment.saRelPara)
    if not ida_segment.add_segm_ex(segment, name, sclass, ida_segment.ADDSEG_NOSREG | ida_segment.ADDSEG_QUIET):
        raise RuntimeError(f"cannot create segment {name} at 0x{start:08X}..0x{end:08X}")
    return ida_segment.getseg(start)


def _permissions(header: ProgramHeader) -> int:
    perm = 0
    if header.readable:
        perm |= ida_segment.SEGPERM_READ
    if header.writable:
        perm |= ida_segment.SEGPERM_WRITE
    if header.executable:
        perm |= ida_segment.SEGPERM_EXEC
    return perm


def _unique(name: str, used: set[str]) -> str:
    candidate, number = name, 1
    while candidate in used:
        candidate = f"{name}{number}"
        number += 1
    used.add(candidate)
    return candidate


def create_load_segments(headers: list[ProgramHeader], image: Image, file_backed: bool) -> None:
    """One IDA segment per PT_LOAD segment, named by its permissions.

    A writable segment whose p_memsz exceeds p_filesz is split: the part beyond the
    file data becomes a separate .bss segment, left uninitialised. Bytes come from
    the image (already relocated and linked). When the input file is the ELF itself,
    IDA is told where each segment's bytes are in the file.
    """
    used: set[str] = set()
    for header in headers:
        if header.memsz == 0:
            continue
        data = bytes(image.segment(header.index).data)
        perm = _permissions(header)
        start, end = header.vaddr, header.vaddr + header.memsz

        if header.executable:
            name, sclass, seg_type = ".text", "CODE", ida_segment.SEG_CODE
        elif header.writable:
            name, sclass, seg_type = ".data", "DATA", ida_segment.SEG_DATA
        else:
            name, sclass, seg_type = ".rodata", "CONST", ida_segment.SEG_DATA

        split_bss = header.writable and header.memsz > header.filesz and header.filesz > 0
        initialised_end = start + header.filesz if split_bss else end
        if header.writable and header.filesz == 0:
            name, sclass, seg_type = ".bss", "BSS", ida_segment.SEG_BSS

        segment = add_segment(start, initialised_end, _unique(name, used), sclass, seg_type, perm, header.align)
        if header.executable:
            arm.default_to_thumb(segment)
        if header.filesz:
            file_position = header.offset if file_backed else -1
            ida_loader.mem2base(data[:header.filesz], start, file_position)

        if split_bss:
            add_segment(initialised_end, end, _unique(".bss", used), "BSS", ida_segment.SEG_BSS, perm,
                        header.align)


def create_extern_segment(start: int, end: int) -> None:
    """A segment for imported variables: one 4-byte slot per variable, never loaded."""
    if end <= start:
        return
    add_segment(start, end, "extern", "XTRN", ida_segment.SEG_XTRN, ida_segment.SEGPERM_READ, 16)
    for ea in range(start, end, 4):
        ida_bytes.create_dword(ea, 4)
