"""Defining the module's own structures: module info, process parameters, TLS, unwind tables."""

from __future__ import annotations

import ida_bytes
import ida_lines
import ida_nalt

from ..formats.module import ModuleInfo, VitaModule, WellKnownNid
from . import types
from .symbols import set_name


def annotate_module_info(info: ModuleInfo) -> None:
    types.apply_type(info.address, "sce_module_info_raw")
    set_name(info.address, "module_info")
    details = [
        f"module {info.name!r} v{info.version[0]}.{info.version[1]}, NID 0x{info.module_nid:08X}",
        f"exports 0x{info.export_top:08X}..0x{info.export_end:08X}, "
        f"imports 0x{info.import_top:08X}..0x{info.import_end:08X}",
    ]
    ida_bytes.set_cmt(info.address, "\n".join(details), True)

    if info.tls_start is not None:
        set_name(info.tls_start, "__tls_start")
        ida_bytes.set_cmt(info.tls_start, f"TLS initialisation image: 0x{info.tls_filesz:X} bytes "
                                          f"initialised, 0x{info.tls_memsz:X} per thread", False)


def annotate_process_param(module: VitaModule) -> None:
    export = module.main_export_symbol(WellKnownNid.PROCESS_PARAM)
    if export is None or not module.image.contains(export.address, 0x30):
        return
    address = export.address
    size = module.image.u32(address)
    types.apply_type(address, "sce_process_param_v6" if size >= 0x34 else "sce_process_param")

    thread_name, libc_param = module.image.u32(address + 0x10), module.image.u32(address + 0x2C)
    if thread_name and module.image.contains(thread_name):
        ida_bytes.create_strlit(thread_name, 0, ida_nalt.STRTYPE_C)
    if libc_param and module.image.contains(libc_param):
        set_name(libc_param, "sceLibcParam")


def annotate_unwind_tables(module: VitaModule) -> None:
    info = module.module_info
    if info.exidx_top is not None and module.exidx:
        types.apply_type(info.exidx_top, types.array_of("arm_exidx_entry", len(module.exidx)))
        set_name(info.exidx_top, "__exidx_start")
        set_name(info.exidx_end, "__exidx_end")
    if info.extab_top is not None:
        set_name(info.extab_top, "__extab_start")
        set_name(info.extab_end, "__extab_end")


def add_header_comment(module: VitaModule, source: str) -> None:
    """Shown at the top of the listing."""
    info = module.module_info
    lines = [
        f"PlayStation Vita {module.elf.type.name} module {info.name!r} "
        f"v{info.version[0]}.{info.version[1]} (loaded from {source} by vita-ida)",
        f"Module NID 0x{info.module_nid:08X}, attributes 0x{info.attributes:04X}",
    ]
    objects = sorted({name for name, _ in module.sdk_libraries()})
    if objects:
        lines.append(f"Linked SDK objects ({len(objects)}):")
        for start in range(0, len(objects), 6):
            lines.append("    " + ", ".join(objects[start:start + 6]))
    for line in lines:
        ida_lines.add_pgm_cmt(line)
