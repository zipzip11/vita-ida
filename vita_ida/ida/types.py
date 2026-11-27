"""Types for the SCE module structures, declared as C and applied to the database."""

from __future__ import annotations

import pathlib

import ida_bytes
import ida_typeinf

# Names follow vita-toolchain's sce-elf.h, which Vita developers will recognise.
# Fields that hold offsets from the module info's segment are plain integers.
DECLARATIONS = r"""
typedef struct sce_module_info_raw {
    unsigned short attributes;
    unsigned char version[2];       /* major, minor */
    char name[27];
    unsigned char type;             /* 6 for modules and executables */
    void *gp_value;
    unsigned int export_top;        /* offsets from the start of the segment */
    unsigned int export_end;
    unsigned int import_top;
    unsigned int import_end;
    unsigned int module_nid;
    unsigned int tls_start;
    unsigned int tls_filesz;
    unsigned int tls_memsz;
    unsigned int module_start;      /* 0 or 0xFFFFFFFF if none */
    unsigned int module_stop;
    unsigned int exidx_top;
    unsigned int exidx_end;
    unsigned int extab_top;
    unsigned int extab_end;
} sce_module_info_raw;

typedef struct sce_module_exports_raw {
    unsigned short size;            /* 0x20 */
    unsigned char version[2];
    unsigned short attributes;      /* 0x8000: main export, 0x4000: syscall export */
    unsigned short num_functions;
    unsigned short num_vars;
    unsigned short num_tls_vars;
    unsigned char hashinfo;
    unsigned char hashinfotls;
    unsigned char reserved;
    unsigned char nidaltsets;
    unsigned int library_nid;
    const char *library_name;
    unsigned int *nid_table;        /* functions, then variables, then TLS variables */
    void **entry_table;
} sce_module_exports_raw;

typedef struct sce_module_imports_raw {
    unsigned short size;            /* 0x34 */
    unsigned short version;
    unsigned short attributes;      /* 0x0008: weak import */
    unsigned short num_functions;
    unsigned short num_vars;
    unsigned short num_tls_vars;
    unsigned int reserved1;
    unsigned int library_nid;
    const char *library_name;
    unsigned int reserved2;
    unsigned int *func_nid_table;
    void **func_entry_table;        /* the function stubs */
    unsigned int *var_nid_table;
    void **var_entry_table;         /* reference tables: where each variable is used */
    unsigned int *tls_nid_table;
    void **tls_entry_table;
} sce_module_imports_raw;

typedef struct sce_module_imports_short_raw {
    unsigned short size;            /* 0x24 */
    unsigned short version;
    unsigned short attributes;
    unsigned short num_functions;
    unsigned short num_vars;
    unsigned short unknown;
    unsigned int library_nid;
    const char *library_name;
    unsigned int *func_nid_table;
    void **func_entry_table;
    unsigned int *var_nid_table;
    void **var_entry_table;
} sce_module_imports_short_raw;

typedef struct sce_process_param {
    unsigned int size;              /* 0x30 (version 5) or 0x34 (version 6) */
    unsigned int magic;             /* 'PSP2' */
    unsigned int version;
    unsigned int sdk_version;
    const char *main_thread_name;
    int main_thread_priority;
    unsigned int main_thread_stack_size;
    unsigned int main_thread_attribute;
    const char *process_name;
    unsigned int process_preload_disabled;
    unsigned int main_thread_cpu_affinity_mask;
    const void *sce_libc_param;
} sce_process_param;

typedef struct sce_process_param_v6 {
    sce_process_param base;
    unsigned int unknown;
} sce_process_param_v6;

typedef struct arm_exidx_entry {
    int function;                   /* prel31 offset to the function */
    unsigned int unwind;            /* 1: can't unwind; bit 31: inline data; else prel31 to extab */
} arm_exidx_entry;
"""


def declare_types() -> None:
    errors = ida_typeinf.parse_decls(None, DECLARATIONS, None, ida_typeinf.HTI_DCL)
    if errors:
        raise RuntimeError(f"{errors} errors in vita-ida's type declarations")


def parse_type(declaration: str) -> ida_typeinf.tinfo_t:
    """A type from C: a declared name ("arm_exidx_entry") or any type ("unsigned int *")."""
    tif = ida_typeinf.tinfo_t()
    if ida_typeinf.parse_decl(tif, None, declaration + ";", ida_typeinf.PT_SIL | ida_typeinf.PT_TYP) is None:
        raise ValueError(f"cannot parse type {declaration!r}")
    return tif


def array_of(element: str, count: int) -> ida_typeinf.tinfo_t:
    array = ida_typeinf.tinfo_t()
    array.create_array(parse_type(element), count)
    return array


def apply_type(ea: int, declaration: str | ida_typeinf.tinfo_t) -> bool:
    """Apply a type (C text such as "sce_module_info_raw", or a tinfo) to the data at ea."""
    tif = parse_type(declaration) if isinstance(declaration, str) else declaration
    ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, tif.get_size())
    return ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE)


# -- prototypes from the bundled type libraries (built by tools/build_til.py) ----------

TYPE_LIBRARY_DIR = pathlib.Path(__file__).resolve().parent.parent / "data"


def load_type_libraries(kernel: bool) -> list[str]:
    """Add the vita-headers type libraries to the database; returns the ones loaded.

    Kernel modules get the kernel library first (its declarations win), then the
    user one, since kernel modules also export syscalls declared on the user side.
    """
    names = ["vita_kernel", "vita_user"] if kernel else ["vita_user"]
    loaded = []
    for name in names:
        path = TYPE_LIBRARY_DIR / f"{name}.til"
        if path.exists() and ida_typeinf.add_til(str(path), ida_typeinf.ADDTIL_DEFAULT) == ida_typeinf.ADDTIL_OK:
            loaded.append(name)
    return loaded


def declared_type(name: str) -> ida_typeinf.tinfo_t | None:
    """The type of a function or variable declared in the loaded type libraries."""
    til = ida_typeinf.get_idati()
    found = ida_typeinf.get_named_type(til, name, ida_typeinf.NTF_SYMU)
    if found is None:
        return None
    tif = ida_typeinf.tinfo_t()
    return tif if tif.deserialize(til, found[1], found[2]) else None


def apply_declared_type(ea: int, name: str, functions_only: bool = False) -> bool:
    tif = declared_type(name)
    if tif is None or (functions_only and not tif.is_func()):
        return False
    return ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE)
