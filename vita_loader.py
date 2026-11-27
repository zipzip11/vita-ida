"""IDA loader for PlayStation Vita executables and modules (vita-ida).

Opens eboot.bin, .suprx and .skprx files as ELF or as unencrypted SELF (decrypted
dumps and homebrew FSELFs). Install by symlinking this file into IDA's loaders
directory (see install.sh); the vita_ida package is found next to the real file.
"""

from __future__ import annotations

import os
import struct
import sys

_REPOSITORY = os.path.dirname(os.path.realpath(__file__))
if _REPOSITORY not in sys.path:
    sys.path.insert(0, _REPOSITORY)

import ida_kernwin  # noqa: E402
import ida_loader  # noqa: E402

HEADER_READ_SIZE = 0x1000  # a SELF header (SCE header, ELF header, segment infos) fits in its first page


def _forget_package() -> None:
    """Drop cached vita_ida modules so edits take effect without restarting IDA."""
    for name in list(sys.modules):
        if name == "vita_ida" or name.startswith("vita_ida."):
            del sys.modules[name]


def _format_name(header: bytes) -> str | None:
    from vita_ida.formats.elf import ElfType, is_vita_elf, parse_header
    from vita_ida.formats.self import SelfFile, is_self

    kinds = {
        ElfType.SCE_EXEC: "executable",
        ElfType.SCE_RELEXEC: "relocatable module",
        ElfType.SCE_PSP2RELEXEC: "relocatable module (early SDK)",
    }
    if is_vita_elf(header):
        return f"PlayStation Vita ELF ({kinds[ElfType(parse_header(header).type)]})"
    if is_self(header):
        self_file = SelfFile(header)  # raises on a damaged header; accept_file catches that
        kind = kinds.get(self_file.elf_header.type, "module")
        if self_file.is_encrypted:
            return f"PlayStation Vita SELF ({kind}, encrypted: cannot be loaded)"
        return f"PlayStation Vita SELF ({kind})"
    return None


def accept_file(li, filename):
    li.seek(0)
    header = li.read(HEADER_READ_SIZE)
    try:
        name = _format_name(header)
    except Exception:  # never let a bug here break opening unrelated files
        return 0
    if name is None:
        return 0
    # ACCEPT_FIRST puts this loader above IDA's ELF loader, which rejects these files.
    return {"format": name, "processor": "arm", "options": 1 | ida_loader.ACCEPT_FIRST}


def load_file(li, neflags, format):
    _forget_package()
    from vita_ida.formats.module import load_module
    from vita_ida.formats.self import SelfEncryptedError, is_self
    from vita_ida.ida.loader import load_module_into_database

    li.seek(0)
    data = li.read(li.size())
    try:
        module = load_module(data)
    except SelfEncryptedError as error:
        ida_kernwin.warning(f"vita-ida: {error}")
        return 0
    except (ValueError, struct.error, IndexError) as error:  # a damaged or truncated file
        ida_kernwin.warning(f"vita-ida: cannot load this file: {error}")
        return 0

    source = "SELF" if is_self(data) else "ELF"
    load_module_into_database(module, file_backed=(source == "ELF"), source=source)
    return 1


def move_segm(frm, to, sz, fileformatname):
    """Called by IDA when the database is rebased or a segment is moved."""
    from vita_ida.ida.rebase import move_fixups

    move_fixups(frm, to, sz)
    return 1
