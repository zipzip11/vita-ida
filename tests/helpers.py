"""Checks shared by the tests."""

from __future__ import annotations

from vita_ida.formats.relocations import RelocType, apply_relocation

MOV_TYPES = (RelocType.THM_MOVW_ABS_NC, RelocType.THM_MOVT_ABS, RelocType.MOVW_ABS_NC, RelocType.MOVT_ABS)


def is_movw_or_movt(reloc_type: int, word: int) -> bool:
    """Whether the instruction word matches the MOVW/MOVT the relocation type expects."""
    if reloc_type in (RelocType.THM_MOVW_ABS_NC, RelocType.THM_MOVT_ABS):
        opcode = 0xF240 if reloc_type == RelocType.THM_MOVW_ABS_NC else 0xF2C0
        return (word & 0xFBF0) == opcode and not (word & 0x80000000)
    opcode = 0x03000000 if reloc_type == RelocType.MOVW_ABS_NC else 0x03400000
    return (word & 0x0FF00000) == opcode


def thumb_mov_immediate(word: int) -> int:
    """The 16-bit immediate of a Thumb MOVW/MOVT (inverse of the relocation encoder)."""
    upper, lower = word & 0xFFFF, word >> 16
    return ((upper & 0xF) << 12) | (((upper >> 10) & 1) << 11) | (((lower >> 12) & 7) << 8) | (lower & 0xFF)


def check_relocations_are_identity(module) -> None:
    """Modules are linked at their p_vaddr, so applying every relocation there must change
    nothing, and each MOVW/MOVT relocation must land on a MOVW/MOVT instruction."""
    before = {index: bytes(segment.data) for index, segment in module.image.segments.items()}
    for relocation in module.relocations:
        apply_relocation(module.image, relocation.type, relocation.address, relocation.target)
        if relocation.type in MOV_TYPES:
            assert is_movw_or_movt(relocation.type, module.image.u32(relocation.address)), \
                f"{relocation} does not patch a MOVW/MOVT"
    for index, segment in module.image.segments.items():
        assert bytes(segment.data) == before[index], f"segment {index} changed"
