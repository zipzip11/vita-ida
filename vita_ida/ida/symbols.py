"""Naming imports and exports, and marking the functions they reveal."""

from __future__ import annotations

import ida_bytes
import ida_nalt
import ida_entry
import ida_funcs
import ida_name
import ida_offset
import ida_ua

from ..formats.linking import LinkResult
from ..formats.module import (IMPORT_STUB_SIZE, WELL_KNOWN_NAMES, ExportLibrary, ImportLibrary,
                              SymbolKind, VitaModule)
from ..nids import NidDatabase
from . import arm, types

# Imported functions that never return; marking them keeps analysis from running
# into whatever follows the call.
NO_RETURN = {
    "abort", "exit", "_Exit", "__stack_chk_fail", "_Assert", "_SCE_Assert", "longjmp",
    "sceKernelExitProcess", "sceKernelExitThread", "sceKernelExitDeleteThread",
    "_ZSt9terminatev", "__cxa_throw", "__cxa_rethrow", "__cxa_bad_cast", "__cxa_bad_typeid",
    "__cxa_pure_virtual", "_Unwind_Resume",
}


def set_name(ea: int, name: str) -> None:
    """Name ea; if the name is taken, IDA adds a numeric suffix."""
    ida_name.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_FORCE | ida_name.SN_NOCHECK)


class Namer:
    """Turns (library, NID) into a name, falling back to <Library>_<NID>."""

    def __init__(self, nids: NidDatabase):
        self.nids = nids
        self.known = 0
        self.unknown = 0
        self.typed = 0  # symbols that got a prototype from the type libraries

    def apply_type(self, ea: int, name: str, functions_only: bool = False) -> None:
        if types.apply_declared_type(ea, name, functions_only):
            self.typed += 1

    def name(self, library_name: str | None, library_nid: int, nid: int, main_library: bool = False) -> str:
        if main_library and nid in WELL_KNOWN_NAMES:
            self.known += 1
            return WELL_KNOWN_NAMES[nid]
        name = self.nids.symbol_name(library_nid, nid)
        if name:
            self.known += 1
            return name
        self.unknown += 1
        prefix = library_name or self.nids.library_name(library_nid) or "syslib"
        return f"{prefix}_{nid:08X}"


def _define_nid_table(start: int, nids: list[int], names: list[str]) -> None:
    for i, (nid, name) in enumerate(zip(nids, names)):
        ea = start + 4 * i
        ida_bytes.create_dword(ea, 4)
        ida_bytes.set_cmt(ea, name, True)


def _define_pointer_table(start: int, count: int) -> None:
    for i in range(count):
        ea = start + 4 * i
        ida_bytes.create_dword(ea, 4)
        ida_offset.op_plain_offset(ea, 0, 0)


def _define_library_name(ea: int) -> None:
    if ea:
        ida_bytes.create_strlit(ea, 0, ida_nalt.STRTYPE_C)


# -- imports ----------------------------------------------------------------------------

def _annotate_import_library(library: ImportLibrary, namer: Namer) -> dict[int, str]:
    """Define the import structure and its tables; return a name for each symbol (by slot)."""
    struct_name = "sce_module_imports_raw" if library.size == 0x34 else "sce_module_imports_short_raw"
    types.apply_type(library.address, struct_name)
    set_name(library.address, f"__imports_{library.name}")
    _define_library_name(library.name_address)

    names: dict[int, str] = {}
    for kind, nid_table, entry_table in (
            (SymbolKind.FUNCTION, library.func_nid_table, library.func_entry_table),
            (SymbolKind.VARIABLE, library.var_nid_table, library.var_entry_table),
            (SymbolKind.TLS_VARIABLE, library.tls_nid_table, library.tls_entry_table)):
        symbols = library.of_kind(kind)
        if not symbols:
            continue
        symbol_names = [namer.name(library.name, library.nid, symbol.nid) for symbol in symbols]
        _define_nid_table(nid_table, [symbol.nid for symbol in symbols], symbol_names)
        _define_pointer_table(entry_table, len(symbols))
        for symbol, name in zip(symbols, symbol_names):
            names[symbol.nid_slot] = name
    return names


def apply_imports(module: VitaModule, link_result: LinkResult, namer: Namer) -> int:
    """Name import stubs and extern slots; returns the number of stubs."""
    names_by_slot: dict[int, str] = {}
    for library in module.imports:
        names_by_slot.update(_annotate_import_library(library, namer))

    # Stubs are ARM code. Give each its mode, and switch back to Thumb after a stub
    # unless another stub follows.
    stubs = {symbol.entry: (library, symbol) for library in module.imports
             for symbol in library.of_kind(SymbolKind.FUNCTION)}
    for stub in stubs:
        arm.set_mode(stub, thumb=False)
    for stub in stubs:
        if stub + IMPORT_STUB_SIZE not in stubs:
            arm.set_mode(stub + IMPORT_STUB_SIZE, thumb=True)

    for stub, (library, symbol) in stubs.items():
        name = names_by_slot[symbol.nid_slot]
        set_name(stub, name)
        ida_bytes.set_cmt(stub, f"import from {library.name}, NID 0x{symbol.nid:08X}", False)
        ida_ua.create_insn(stub)
        if ida_funcs.add_func(stub, stub + IMPORT_STUB_SIZE) or ida_funcs.get_func(stub):
            function = ida_funcs.get_func(stub)
            function.flags |= ida_funcs.FUNC_LIB
            if name in NO_RETURN:
                function.flags |= ida_funcs.FUNC_NORET
            ida_funcs.update_func(function)
        namer.apply_type(stub, name, functions_only=True)

    for slot in link_result.extern_slots:
        name = names_by_slot[slot.symbol.nid_slot]
        set_name(slot.address, name)
        ida_bytes.set_cmt(slot.address, f"imported variable from {slot.library.name}, "
                                        f"NID 0x{slot.symbol.nid:08X}", False)
        namer.apply_type(slot.address, name)
    return len(stubs)


# -- exports ----------------------------------------------------------------------------

def apply_exports(module: VitaModule, namer: Namer) -> list[tuple[int, bool]]:
    """Name exports and add them as entry points; returns (address, thumb) of exported functions."""
    functions = []
    for library in module.exports:
        types.apply_type(library.address, "sce_module_exports_raw")
        set_name(library.address, f"__exports_{library.name or 'main'}")
        _define_library_name(library.name_address)

        names = [namer.name(library.name, library.nid, symbol.nid, library.is_main)
                 for symbol in library.symbols]
        _define_nid_table(library.nid_table, [symbol.nid for symbol in library.symbols], names)
        _define_pointer_table(library.entry_table, len(library.symbols))

        for symbol, name in zip(library.symbols, names):
            if symbol.kind == SymbolKind.FUNCTION:
                arm.set_mode(symbol.address, symbol.is_thumb)
                ida_entry.add_entry(symbol.address, symbol.address, name, True)
                namer.apply_type(symbol.address, name, functions_only=True)
                functions.append((symbol.address, symbol.is_thumb))
            else:
                ida_entry.add_entry(symbol.address, symbol.address, name, False)
            library_label = library.name or "main export"
            ida_bytes.set_cmt(symbol.address, f"exported by {library_label}, NID 0x{symbol.nid:08X}", False)
    return functions
