"""Recording fixups: telling IDA which values in the image are addresses.

With fixups IDA turns relocated data into offsets during analysis, shows MOVW/MOVT
pairs as one address, and can rebase the database (Edit > Segments > Rebase
program): see rebase.py. The convention (full target address in ``off`` for MOVW
and MOVT alike) is the one IDA's own ELF loader uses.
"""

from __future__ import annotations

import ida_fixup
import ida_segment

from ..formats.linking import Fixup

FIXUP_TYPES = {
    "OFF32": ida_fixup.FIXUP_OFF32,
    "LOW16": ida_fixup.FIXUP_LOW16,
    "HIGH16": ida_fixup.FIXUP_HI16,
}


def record_fixups(fixups: list[Fixup]) -> None:
    for fixup in fixups:
        flags = ida_fixup.FIXUPF_EXTDEF if fixup.external else 0
        data = ida_fixup.fixup_data_t(FIXUP_TYPES[fixup.kind], flags)
        segment = ida_segment.getseg(fixup.target)
        data.sel = segment.sel if segment else 0
        data.off = fixup.target
        ida_fixup.set_fixup(fixup.address, data)
