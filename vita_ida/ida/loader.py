"""Loading a parsed Vita module into the IDA database."""

from __future__ import annotations

import os

import ida_diskio
import ida_entry
import ida_ida
import ida_idaapi
import ida_kernwin
import ida_segment

from ..formats.linking import link
from ..formats.module import VitaModule, WellKnownNid
from ..nids import NidDatabase, read_text_names
from . import annotate, arm, fixups, segments, symbols, types

USER_NID_FILE = "vita_nids.txt"  # optional "NID name" lines in the IDA user directory


def log(message: str) -> None:
    ida_kernwin.msg(f"[vita-ida] {message}\n")


def load_nid_database() -> NidDatabase:
    nids = NidDatabase.load_bundled()
    user_file = os.path.join(ida_diskio.get_user_idadir(), USER_NID_FILE)
    if os.path.exists(user_file):
        names = read_text_names(user_file)
        nids.add_names(names)
        log(f"{len(names)} names from {user_file}")
    return nids


def is_kernel_module(module: VitaModule, nids: NidDatabase) -> bool:
    """A module that imports kernel libraries (the NID database knows which ones are)."""
    return any(nids.libraries[library.nid].kernel for library in module.imports
               if library.nid in nids.libraries)


def _module_start(module: VitaModule) -> tuple[int, bool] | None:
    """Address and mode of module_start: the main export's copy carries the Thumb bit."""
    export = module.main_export_symbol(WellKnownNid.MODULE_START)
    if export is not None:
        return export.address, export.is_thumb
    value = module.module_info.module_start
    if value is None:
        return None
    return value & ~1, True  # without the export, assume Thumb like almost all Vita code


def load_module_into_database(module: VitaModule, file_backed: bool, source: str) -> None:
    link_result = link(module)

    arm.configure_processor()
    types.declare_types()

    segments.create_load_segments(module.elf.load_segments, module.image, file_backed)
    segments.create_extern_segment(link_result.extern_start, link_result.extern_end)
    fixups.record_fixups(link_result.fixups)

    annotate.annotate_module_info(module.module_info)
    annotate.annotate_process_param(module)
    annotate.annotate_unwind_tables(module)

    # Modes are set from the least to the most authoritative source, each overriding
    # the previous one at the same address: import stubs (ARM), unwind table entries
    # (Thumb bit in each function address), then exports.
    nids = load_nid_database()
    namer = symbols.Namer(nids)
    type_libraries = types.load_type_libraries(kernel=is_kernel_module(module, nids))
    stub_count = symbols.apply_imports(module, link_result, namer)
    for entry in module.exidx:
        arm.set_mode(entry.function & ~1, bool(entry.function & 1))
    exported = symbols.apply_exports(module, namer)

    start = _module_start(module)
    if start is not None:
        address, thumb = start
        already_exported = ida_entry.get_entry(address) != ida_idaapi.BADADDR  # ordinal = address
        if not already_exported:
            arm.set_mode(address, thumb)
            ida_entry.add_entry(address, address, "module_start", True)
        # IDA computes the start address from start_cs and start_ip; leaving start_cs
        # unset (BADADDR) makes it wrap around to start_ip - 0x10.
        ida_ida.inf_set_start_cs(ida_segment.getseg(address).sel)
        ida_ida.inf_set_start_ip(address)
        ida_ida.inf_set_start_ea(address)

    for entry in module.exidx:
        arm.queue_function(entry.function & ~1)

    annotate.add_header_comment(module, source)

    log(f"{module.elf.type.name} module {module.module_info.name!r}: "
        f"{len(module.exports)} export libraries ({len(exported)} functions), "
        f"{len(module.imports)} import libraries ({stub_count} functions, "
        f"{len(link_result.extern_slots)} variables)")
    log(f"names: {namer.known} from the NID database, {namer.unknown} unknown; "
        f"{namer.typed} prototypes from {', '.join(type_libraries) or 'no type library'}; "
        f"{len(module.relocations)} relocations, {len(link_result.fixups)} fixups, "
        f"{len(module.exidx)} functions from unwind tables")
    for warning in module.warnings + link_result.warnings:
        log(f"warning: {warning}")
