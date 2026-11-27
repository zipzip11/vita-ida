#!/usr/bin/env python3
"""Print what vita-ida's parsers see in a PS Vita ELF or SELF, without IDA.

    tools/dump_module.py eboot.bin [--symbols] [--relocations] [--nids nids.json]
"""

from __future__ import annotations

import argparse
import collections
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from vita_ida.formats.module import (WELL_KNOWN_NAMES, ExportAttribute, SymbolKind,  # noqa: E402
                                     VitaModule, load_module)
from vita_ida.nids import NidDatabase  # noqa: E402


def optional(value: int | None) -> str:
    return "-" if value is None else f"0x{value:08X}"


def print_header(module: VitaModule) -> None:
    elf, info = module.elf, module.module_info
    print(f"ELF type     {elf.type.name} (0x{elf.header.type:04X})")
    print("Segments")
    for segment in elf.segments:
        flags = "".join(c if f else "-" for c, f in
                        (("R", segment.readable), ("W", segment.writable), ("X", segment.executable)))
        print(f"  [{segment.index}] {segment.type_name:<16} vaddr 0x{segment.vaddr:08X} "
              f"filesz 0x{segment.filesz:08X} memsz 0x{segment.memsz:08X} {flags}")
    print(f"Module info  0x{info.address:08X}: {info.name!r} v{info.version[0]}.{info.version[1]} "
          f"attr 0x{info.attributes:04X} type {info.type} nid 0x{info.module_nid:08X}")
    print(f"  exports    0x{info.export_top:08X}..0x{info.export_end:08X}   "
          f"imports 0x{info.import_top:08X}..0x{info.import_end:08X}")
    print(f"  start      {optional(info.module_start)}   stop {optional(info.module_stop)}")
    print(f"  tls        {optional(info.tls_start)} filesz 0x{info.tls_filesz:X} memsz 0x{info.tls_memsz:X}")
    print(f"  exidx      {optional(info.exidx_top)}..{optional(info.exidx_end)}   "
          f"extab {optional(info.extab_top)}..{optional(info.extab_end)}")


def symbol_name(nids: NidDatabase | None, library_nid: int, nid: int, main: bool) -> str:
    if main and nid in WELL_KNOWN_NAMES:
        return WELL_KNOWN_NAMES[nid]
    name = nids.symbol_name(library_nid, nid) if nids else None
    return name or "?"


def print_exports(module: VitaModule, nids: NidDatabase | None, show_symbols: bool) -> None:
    print(f"Exports ({len(module.exports)} libraries)")
    for library in module.exports:
        attributes = ExportAttribute(library.attributes)
        counts = collections.Counter(symbol.kind.name.lower() for symbol in library.symbols)
        print(f"  {library.name or '(main)':<24} nid 0x{library.nid:08X} attr {attributes!r} "
              f"{dict(counts)}")
        if show_symbols:
            for symbol in library.symbols:
                mode = " thumb" if symbol.is_thumb else ""
                name = symbol_name(nids, library.nid, symbol.nid, library.is_main)
                print(f"      {symbol.kind.name[0]} 0x{symbol.nid:08X} -> 0x{symbol.address:08X}{mode}  {name}")


def print_imports(module: VitaModule, nids: NidDatabase | None, show_symbols: bool) -> None:
    print(f"Imports ({len(module.imports)} libraries)")
    for library in module.imports:
        counts = collections.Counter(symbol.kind.name.lower() for symbol in library.symbols)
        references = sum(len(symbol.references) for symbol in library.symbols)
        print(f"  {library.name:<24} nid 0x{library.nid:08X} attr 0x{library.attributes:04X} "
              f"size 0x{library.size:X} {dict(counts)} references {references}")
        if show_symbols:
            for symbol in library.symbols:
                name = symbol_name(nids, library.nid, symbol.nid, False)
                where = f"stub 0x{symbol.entry:08X}" if symbol.kind == SymbolKind.FUNCTION \
                    else f"refs 0x{symbol.entry:08X}"
                print(f"      {symbol.kind.name[0]} 0x{symbol.nid:08X} {where} "
                      f"({len(symbol.references)} uses)  {name}")


def print_relocations(module: VitaModule, show_all: bool) -> None:
    counts = collections.Counter(relocation.type_name for relocation in module.relocations)
    print(f"Relocations  {len(module.relocations)} {dict(counts)}")
    if show_all:
        for relocation in module.relocations:
            segment = "abs" if relocation.symbol_segment is None else f"seg{relocation.symbol_segment}"
            print(f"  0x{relocation.address:08X} {relocation.type_name:<22} -> 0x{relocation.target:08X} ({segment})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("file", type=pathlib.Path)
    parser.add_argument("--symbols", action="store_true", help="list every import and export")
    parser.add_argument("--relocations", action="store_true", help="list every relocation")
    parser.add_argument("--nids", type=pathlib.Path, help="NID database (default: the bundled one)")
    args = parser.parse_args()

    module = load_module(args.file.read_bytes())
    nids = NidDatabase.load(args.nids) if args.nids else NidDatabase.load_bundled()

    print_header(module)
    print(f"Exidx        {len(module.exidx)} entries")
    print_exports(module, nids, args.symbols)
    print_imports(module, nids, args.symbols)
    print_relocations(module, args.relocations)
    libraries = module.sdk_libraries()
    if libraries:
        names = sorted(set(name for name, _ in libraries))
        print(f"SDK objects  {len(libraries)} linked: {', '.join(names[:12])}{' ...' if len(names) > 12 else ''}")
    for warning in module.warnings:
        print(f"warning: {warning}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
