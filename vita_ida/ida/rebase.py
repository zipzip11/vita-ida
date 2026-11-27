"""Re-applying fixups when the user rebases the database or moves a segment.

IDA's generic FIXUP_LOW16/FIXUP_HI16 handling writes the raw 16 bits over the
instruction, which destroys MOVW/MOVT (true of IDA's own ELF loader as well). When
a loader defines move_segm, IDA leaves all fixups to it, so vita-ida re-encodes
every fixed-up site itself: plain 32-bit words for OFF32, and the immediate fields
of ARM or Thumb MOVW/MOVT for LOW16/HIGH16.

IDA moves the fixup records with their sites before calling move_segm, but leaves
their targets (fixup_data_t.off) as they were; they are updated here.
"""

from __future__ import annotations

import ida_bytes
import ida_fixup
import ida_idaapi
import ida_segment

from ..formats.relocations import RelocType, relocated_word


def _is_thumb_mov(word: int) -> bool:
    """A 32-bit Thumb MOVW/MOVT (first halfword 11110x10x100xxxx)."""
    return (word & 0xFB70) == 0xF240


def _mov_relocation_type(kind: int, word: int) -> int:
    thumb = _is_thumb_mov(word)
    if kind == ida_fixup.FIXUP_LOW16:
        return RelocType.THM_MOVW_ABS_NC if thumb else RelocType.MOVW_ABS_NC
    return RelocType.THM_MOVT_ABS if thumb else RelocType.MOVT_ABS


def write_fixup_site(ea: int, kind: int, target: int) -> None:
    if kind == ida_fixup.FIXUP_OFF32:
        ida_bytes.put_dword(ea, target)
    elif kind in (ida_fixup.FIXUP_LOW16, ida_fixup.FIXUP_HI16):
        word = ida_bytes.get_dword(ea)
        ida_bytes.put_dword(ea, relocated_word(_mov_relocation_type(kind, word), ea, target, word))


def move_fixups(source: int, destination: int, size: int) -> None:
    """Handle IDA's move_segm callback.

    For a whole-program rebase IDA passes source = BADADDR (-1 in Python) and
    destination = the delta; otherwise one segment of ``size`` bytes moved from source to destination.
    Targets inside the moved range shift by the delta; every site is rewritten.
    """
    if source < 0 or source == ida_idaapi.BADADDR:  # IDAPython passes BADADDR as -1
        delta = destination
        moved = lambda target: True  # noqa: E731
    else:
        delta = destination - source
        moved = lambda target: source <= target < source + size  # noqa: E731

    data = ida_fixup.fixup_data_t()
    ea = ida_fixup.get_first_fixup_ea()
    while ea != ida_idaapi.BADADDR:
        if ida_fixup.get_fixup(data, ea):
            if moved(data.off):
                data.off = (data.off + delta) & 0xFFFFFFFF
                segment = ida_segment.getseg(data.off)
                data.sel = segment.sel if segment else data.sel
                ida_fixup.set_fixup(ea, data)
            write_fixup_site(ea, data.get_type(), data.off)
        ea = ida_fixup.get_next_fixup_ea(ea)
