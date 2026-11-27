"""Prepare a module's image the way the Vita's module loader would, minus the other modules.

* Relocations are applied at the link-time base. Retail and homebrew modules are
  already linked there, so this normally changes nothing; it matters for files
  that were not pre-linked.
* Imported variables get a 4-byte slot each in an "extern" area placed after the
  module, and every reference to them (from the import reference tables) is
  patched to point at the slot. Code that loads an imported variable then shows a
  reference to a named symbol instead of a zero.
* References to an imported function's address (from a stub's reference table)
  are patched to point at the stub.

The result is a list of fixups: the sites whose values are addresses, which the
IDA layer records so the database can be rebased and data offsets are recognised.
"""

from __future__ import annotations

from dataclasses import dataclass

from .module import ImportedSymbol, ImportLibrary, SymbolKind, VitaModule
from .relocations import NO_OP_TYPES, RelocationError, RelocType, apply_relocation

EXTERN_SLOT_SIZE = 4
EXTERN_ALIGNMENT = 0x1000

# Relocation types whose patched value is an absolute address (others are PC-relative
# and survive rebasing unchanged).
ABSOLUTE_TYPES = {
    RelocType.ABS32: "OFF32", RelocType.TARGET1: "OFF32",
    RelocType.MOVW_ABS_NC: "LOW16", RelocType.THM_MOVW_ABS_NC: "LOW16",
    RelocType.MOVT_ABS: "HIGH16", RelocType.THM_MOVT_ABS: "HIGH16",
}


@dataclass(frozen=True)
class ExternSlot:
    library: ImportLibrary
    symbol: ImportedSymbol
    address: int


@dataclass(frozen=True)
class Fixup:
    address: int
    kind: str  # "OFF32", "LOW16" (MOVW) or "HIGH16" (MOVT)
    target: int  # full target address, also for LOW16/HIGH16
    external: bool  # the target is an imported symbol's extern slot


@dataclass
class LinkResult:
    extern_start: int
    extern_slots: list[ExternSlot]
    fixups: list[Fixup]
    warnings: list[str]

    @property
    def extern_end(self) -> int:
        return self.extern_start + EXTERN_SLOT_SIZE * len(self.extern_slots)


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def extern_area_start(module: VitaModule) -> int:
    end = max(segment.end for segment in module.image.segments.values())
    return _align_up(end, EXTERN_ALIGNMENT)


def link(module: VitaModule) -> LinkResult:
    """Apply relocations and import references to module.image; return the fixups."""
    fixups: list[Fixup] = []
    warnings: list[str] = []

    def patch(reloc_type: int, site: int, target: int, external: bool, what: str) -> None:
        if reloc_type in NO_OP_TYPES:
            return
        try:
            apply_relocation(module.image, reloc_type, site, target)
        except (RelocationError, ValueError) as error:
            warnings.append(f"{what} at 0x{site:08X}: {error}")
            return
        if reloc_type in ABSOLUTE_TYPES:
            fixups.append(Fixup(site, ABSOLUTE_TYPES[reloc_type], target & 0xFFFFFFFF, external))

    for relocation in module.relocations:
        if relocation.symbol_segment is None:
            # An absolute value: patch it, but it is not an address to fix up.
            try:
                apply_relocation(module.image, relocation.type, relocation.address, relocation.target)
            except (RelocationError, ValueError) as error:
                warnings.append(f"relocation at 0x{relocation.address:08X}: {error}")
            continue
        patch(relocation.type, relocation.address, relocation.target, False, "relocation")

    start = extern_area_start(module)
    slots: list[ExternSlot] = []
    for library in module.imports:
        for symbol in library.symbols:
            if symbol.kind == SymbolKind.FUNCTION:
                for reference in symbol.references:
                    patch(reference.type, reference.address, symbol.entry + reference.addend,
                          False, f"reference to {library.name} 0x{symbol.nid:08X}")
            elif symbol.kind == SymbolKind.VARIABLE:
                slot = ExternSlot(library, symbol, start + EXTERN_SLOT_SIZE * len(slots))
                slots.append(slot)
                for reference in symbol.references:
                    patch(reference.type, reference.address, slot.address + reference.addend,
                          True, f"reference to {library.name} 0x{symbol.nid:08X}")

    return LinkResult(start, slots, fixups, warnings)
