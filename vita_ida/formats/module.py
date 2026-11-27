"""The SCE module structures: module info, export tables and import tables.

Layouts follow vita-toolchain's sce-elf.h (``sce_module_info_raw``,
``sce_module_exports_raw``, ``sce_module_imports_raw`` and the short import form).
All pointers inside these structures are link-time virtual addresses; the
``*_top``/``*_end`` fields of the module info are offsets from the start of the
segment that holds the module info.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import IntEnum, IntFlag

from .elf import ElfFile, SegmentType
from .image import AddressError, Image
from .relocations import (Relocation, RelocationError, SymbolReference, decode_reference_table,
                          decode_relocations)

MODULE_INFO_SIZE = 0x5C
EXPORTS_SIZE = 0x20
IMPORTS_SIZE = 0x34
IMPORTS_SHORT_SIZE = 0x24
IMPORT_STUB_SIZE = 0x10

NO_ENTRY = (0, 0xFFFFFFFF)  # module_start/module_stop values meaning "none"


class WellKnownNid(IntEnum):
    """NIDs of the symbols a module exports through its unnamed main ("syslib") library."""

    MODULE_START = 0x935CD196
    MODULE_STOP = 0x79F8E492
    MODULE_EXIT = 0x913482A9
    MODULE_BOOTSTART = 0x5C424D40
    MODULE_INFO = 0x6C2224BA
    PROCESS_PARAM = 0x70FBA1E7
    MODULE_SDK_VERSION = 0x936C8A78
    MODULE_START_THREAD_PARAMETER = 0x1A9822A4
    MODULE_STOP_THREAD_PARAMETER = 0xD20886EB
    MODULE_PROC_PARAM = 0x5DD3CA8F  # seen in some kernel modules


WELL_KNOWN_NAMES = {
    WellKnownNid.MODULE_START: "module_start",
    WellKnownNid.MODULE_STOP: "module_stop",
    WellKnownNid.MODULE_EXIT: "module_exit",
    WellKnownNid.MODULE_BOOTSTART: "module_bootstart",
    WellKnownNid.MODULE_INFO: "module_info",
    WellKnownNid.PROCESS_PARAM: "sceProcessParam",
    WellKnownNid.MODULE_SDK_VERSION: "module_sdk_version",
    WellKnownNid.MODULE_START_THREAD_PARAMETER: "module_start_thread_parameter",
    WellKnownNid.MODULE_STOP_THREAD_PARAMETER: "module_stop_thread_parameter",
    WellKnownNid.MODULE_PROC_PARAM: "module_proc_param",
}


class ExportAttribute(IntFlag):
    AUTO_EXPORT = 0x0001
    WEAK_EXPORT = 0x0002
    NOLINK_EXPORT = 0x0004
    PLUGIN_LINK_EXPORT = 0x0010
    SYSCALL_EXPORT = 0x4000  # kernel library callable from user mode through syscalls
    MAIN_EXPORT = 0x8000  # the unnamed library with module_start, module_info, ...


class ImportAttribute(IntFlag):
    WEAK_IMPORT = 0x0008


class ModuleError(ValueError):
    pass


class SymbolKind(IntEnum):
    FUNCTION = 0
    VARIABLE = 1
    TLS_VARIABLE = 2


@dataclass(frozen=True)
class ModuleInfo:
    address: int
    attributes: int
    version: tuple[int, int]  # (major, minor)
    name: str
    type: int
    gp_value: int
    export_top: int  # export_* and import_* are addresses (segment base already added)
    export_end: int
    import_top: int
    import_end: int
    module_nid: int
    tls_start: int | None  # address of the TLS initialisation image, if the module has TLS
    tls_filesz: int
    tls_memsz: int
    # module_start/module_stop as stored, or None if absent. Some linkers set the Thumb
    # bit here and some do not; the main export's copy of module_start always has it.
    module_start: int | None
    module_stop: int | None
    exidx_top: int | None
    exidx_end: int | None
    extab_top: int | None
    extab_end: int | None


@dataclass(frozen=True)
class ExportedSymbol:
    nid: int
    kind: SymbolKind
    value: int  # as stored: functions have the Thumb bit set when they are Thumb code
    nid_slot: int  # address of this symbol's NID in the NID table
    value_slot: int  # address of its entry in the address table

    @property
    def address(self) -> int:
        return self.value & ~1 if self.kind == SymbolKind.FUNCTION else self.value

    @property
    def is_thumb(self) -> bool:
        return self.kind == SymbolKind.FUNCTION and bool(self.value & 1)


@dataclass(frozen=True)
class ExportLibrary:
    address: int  # of the sce_module_exports_raw structure
    size: int
    name: str | None  # None for the unnamed main library
    name_address: int  # of the library name string (0 for the main library)
    nid: int
    version: tuple[int, int]
    attributes: int
    nid_table: int
    entry_table: int
    symbols: list[ExportedSymbol]

    @property
    def is_main(self) -> bool:
        return bool(self.attributes & ExportAttribute.MAIN_EXPORT)

    def of_kind(self, kind: SymbolKind) -> list[ExportedSymbol]:
        return [symbol for symbol in self.symbols if symbol.kind == kind]


@dataclass(frozen=True)
class ImportedSymbol:
    nid: int
    kind: SymbolKind
    nid_slot: int  # address of the NID in the import's NID table
    entry_slot: int  # address of the pointer in the import's entry table
    entry: int  # that pointer: the stub (functions) or the reference table (variables)
    references: list[SymbolReference] = field(default_factory=list)

    @property
    def stub(self) -> int | None:
        """Address of the function's stub (always ARM code)."""
        return self.entry if self.kind == SymbolKind.FUNCTION else None


@dataclass(frozen=True)
class ImportLibrary:
    address: int  # of the import structure
    size: int  # 0x34 or 0x24
    name: str
    name_address: int  # of the library name string
    nid: int
    version: int
    attributes: int
    func_nid_table: int
    func_entry_table: int
    var_nid_table: int
    var_entry_table: int
    tls_nid_table: int
    tls_entry_table: int
    symbols: list[ImportedSymbol]

    def of_kind(self, kind: SymbolKind) -> list[ImportedSymbol]:
        return [symbol for symbol in self.symbols if symbol.kind == kind]


@dataclass(frozen=True)
class ExidxEntry:
    address: int  # of the 8-byte table entry
    function: int  # start of the code it covers (prel31 target)
    unwind: int  # second word: EXIDX_CANTUNWIND (1), inline data (bit 31), or a prel31 offset


def _prel31(image: Image, address: int) -> int:
    value = image.u32(address) & 0x7FFFFFFF
    if value & 0x40000000:
        value -= 0x80000000
    return (address + value) & 0xFFFFFFFF


def _optional_address(base: int, offset: int) -> int | None:
    return None if offset in NO_ENTRY else base + offset


class VitaModule:
    """Everything the loader needs to know about one module, parsed from its ELF."""

    def __init__(self, elf: ElfFile):
        self.elf = elf
        self.image = Image(elf)
        self.warnings: list[str] = []

        self.info_segment = self.image.segment(elf.header.module_info_segment)
        self.module_info = self._parse_module_info(self.info_segment.vaddr + elf.header.module_info_offset)
        self.exports = self._parse_exports()
        self.imports = self._parse_imports()
        self.relocations = self._parse_relocations()
        self.exidx = self._parse_exidx()

    # -- module info -------------------------------------------------------------------

    def _parse_module_info(self, address: int) -> ModuleInfo:
        try:
            raw = self.image.read(address, MODULE_INFO_SIZE)
        except AddressError as error:
            raise ModuleError(f"module info at 0x{address:08X} is outside the loaded segments") from error

        attributes, major, minor = struct.unpack_from("<HBB", raw, 0)
        name = raw[4:31].split(b"\0", 1)[0].decode("ascii", errors="replace")
        module_type = raw[31]
        (gp_value, export_top, export_end, import_top, import_end, module_nid, tls_start,
         tls_filesz, tls_memsz, module_start, module_stop, exidx_top, exidx_end, extab_top,
         extab_end) = struct.unpack_from("<15I", raw, 0x20)

        base = self.info_segment.vaddr
        return ModuleInfo(
            address=address,
            attributes=attributes,
            version=(major, minor),
            name=name,
            type=module_type,
            gp_value=gp_value,
            export_top=base + export_top,
            export_end=base + export_end,
            import_top=base + import_top,
            import_end=base + import_end,
            module_nid=module_nid,
            tls_start=base + tls_start if tls_memsz else None,
            tls_filesz=tls_filesz,
            tls_memsz=tls_memsz,
            module_start=_optional_address(base, module_start),
            module_stop=_optional_address(base, module_stop),
            exidx_top=_optional_address(base, exidx_top) if exidx_end != exidx_top else None,
            exidx_end=_optional_address(base, exidx_end) if exidx_end != exidx_top else None,
            extab_top=_optional_address(base, extab_top) if extab_end != extab_top else None,
            extab_end=_optional_address(base, extab_end) if extab_end != extab_top else None,
        )

    # -- exports -----------------------------------------------------------------------

    def _parse_exports(self) -> list[ExportLibrary]:
        libraries = []
        address = self.module_info.export_top
        while address < self.module_info.export_end:
            size = self.image.u8(address)
            if size != EXPORTS_SIZE:
                self.warnings.append(f"export table at 0x{address:08X} has unknown size 0x{size:X}; stopped reading exports")
                break
            libraries.append(self._parse_export_library(address))
            address += size
        return libraries

    def _parse_export_library(self, address: int) -> ExportLibrary:
        (size, major, minor, attributes, num_functions, num_vars, num_tls_vars, _hashinfo,
         _hashinfotls, _reserved, _nidaltsets, library_nid, library_name, nid_table,
         entry_table) = self.image.unpack("<HBBHHHHBBBBIIII", address)

        count = num_functions + num_vars + num_tls_vars
        nids = self.image.u32_array(nid_table, count)
        values = self.image.u32_array(entry_table, count)
        kinds = ([SymbolKind.FUNCTION] * num_functions + [SymbolKind.VARIABLE] * num_vars
                 + [SymbolKind.TLS_VARIABLE] * num_tls_vars)
        symbols = [
            ExportedSymbol(nid, kind, value, nid_table + 4 * i, entry_table + 4 * i)
            for i, (nid, kind, value) in enumerate(zip(nids, kinds, values))
        ]
        name = self.image.cstring(library_name) if library_name else None
        return ExportLibrary(address, size, name, library_name, library_nid, (major, minor),
                             attributes, nid_table, entry_table, symbols)

    # -- imports -----------------------------------------------------------------------

    def _parse_imports(self) -> list[ImportLibrary]:
        libraries = []
        address = self.module_info.import_top
        while address < self.module_info.import_end:
            size = self.image.u16(address)
            if size not in (IMPORTS_SIZE, IMPORTS_SHORT_SIZE):
                self.warnings.append(f"import table at 0x{address:08X} has unknown size 0x{size:X}; stopped reading imports")
                break
            libraries.append(self._parse_import_library(address, size))
            address += size
        return libraries

    def _parse_import_library(self, address: int, size: int) -> ImportLibrary:
        if size == IMPORTS_SIZE:
            (_size, version, attributes, num_functions, num_vars, num_tls_vars, _reserved1,
             library_nid, library_name, _reserved2, func_nid_table, func_entry_table,
             var_nid_table, var_entry_table, tls_nid_table, tls_entry_table) = \
                self.image.unpack("<HHHHHHIIIIIIIIII", address)
        else:
            (_size, version, attributes, num_functions, num_vars, _unknown, library_nid,
             library_name, func_nid_table, func_entry_table, var_nid_table,
             var_entry_table) = self.image.unpack("<HHHHHHIIIIII", address)
            num_tls_vars, tls_nid_table, tls_entry_table = 0, 0, 0

        name = self.image.cstring(library_name) if library_name else f"lib_{library_nid:08X}"
        symbols: list[ImportedSymbol] = []
        tables = [
            (SymbolKind.FUNCTION, num_functions, func_nid_table, func_entry_table),
            (SymbolKind.VARIABLE, num_vars, var_nid_table, var_entry_table),
            (SymbolKind.TLS_VARIABLE, num_tls_vars, tls_nid_table, tls_entry_table),
        ]
        for kind, count, nid_table, entry_table in tables:
            nids = self.image.u32_array(nid_table, count)
            entries = self.image.u32_array(entry_table, count)
            for i, (nid, entry) in enumerate(zip(nids, entries)):
                references = self._import_references(kind, entry, name, nid)
                symbols.append(ImportedSymbol(nid, kind, nid_table + 4 * i, entry_table + 4 * i,
                                              entry, references))

        return ImportLibrary(address, size, name, library_name, library_nid, version, attributes,
                             func_nid_table, func_entry_table, var_nid_table, var_entry_table,
                             tls_nid_table, tls_entry_table, symbols)

    def _import_references(self, kind: SymbolKind, entry: int, library: str, nid: int) -> list[SymbolReference]:
        """Where the module uses an imported symbol, from the symbol's reference table.

        For a variable the entry points straight at the table. For a function the
        entry is the stub, whose 4th word may point at a table of places that use
        the stub's address (taking a function pointer to an import).
        """
        if kind == SymbolKind.FUNCTION:
            table = self.image.u32(entry + 12) if self.image.contains(entry, IMPORT_STUB_SIZE) else 0
        elif kind == SymbolKind.VARIABLE:
            table = entry
        else:
            # No known module imports TLS variables; their tables are not understood.
            self.warnings.append(f"{library} imports TLS variable 0x{nid:08X}; its references are ignored")
            return []
        if not table:
            return []
        try:
            return decode_reference_table(self.image, table)
        except (RelocationError, AddressError) as error:
            self.warnings.append(f"{library} 0x{nid:08X}: bad reference table: {error}")
            return []

    # -- relocations and unwind tables ---------------------------------------------------

    def _parse_relocations(self) -> list[Relocation]:
        relocations = []
        for segment in self.elf.segments_of_type(SegmentType.SCE_RELA):
            relocations += decode_relocations(self.elf.segment_data(segment), self.image)
        if self.elf.segments_of_type(SegmentType.SCE_ARMRELA):
            self.warnings.append("PT_SCE_ARMRELA relocations (early SDK format) are not supported yet")
        return relocations

    def _parse_exidx(self) -> list[ExidxEntry]:
        info = self.module_info
        if info.exidx_top is None:
            return []
        entries = []
        for address in range(info.exidx_top, info.exidx_end, 8):
            entries.append(ExidxEntry(address, _prel31(self.image, address), self.image.u32(address + 4)))
        return entries

    # -- convenience ---------------------------------------------------------------------

    @property
    def main_export(self) -> ExportLibrary | None:
        return next((library for library in self.exports if library.is_main), None)

    def main_export_symbol(self, nid: int) -> ExportedSymbol | None:
        library = self.main_export
        if library is None:
            return None
        return next((symbol for symbol in library.symbols if symbol.nid == nid), None)

    def sdk_libraries(self) -> list[tuple[str, bytes]]:
        """The PT_SCE_VERSION list: (object name, version blob) for each linked SDK object."""
        result = []
        for segment in self.elf.segments_of_type(SegmentType.SCE_VERSION):
            data = self.elf.segment_data(segment)
            position = 0
            while position < len(data):
                name_length = data[position]
                name = data[position + 1:position + 1 + name_length]
                position += 1 + name_length
                if position >= len(data):
                    break
                version_length = data[position]
                version = data[position + 1:position + 1 + version_length]
                position += 1 + version_length
                result.append((name.rstrip(b":").decode("ascii", errors="replace"), version))
        return result


def load_module(data: bytes) -> VitaModule:
    """Parse a Vita ELF or an unencrypted SELF."""
    from .self import is_self, self_to_elf

    if is_self(data):
        data = self_to_elf(data)
    return VitaModule(ElfFile(data))
