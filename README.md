# vita-ida

An IDA Pro 9 loader for PlayStation Vita executables and modules: `eboot.bin`,
`.suprx` (user modules) and `.skprx` (kernel modules).

## What it does

- Opens **ELF** files and **unencrypted SELF** files (decrypted dumps, homebrew
  FSELFs) directly. Encrypted SELFs are refused with an explanation.
- Creates `.text`, `.data` and `.bss` segments from the program headers, with
  Thumb as the default instruction set and the right mode at every known
  function start.
- Names **imports and exports** from the NID database built from
  [vita-headers](https://github.com/vitasdk/vita-headers), per library. Unknown
  NIDs become `<Library>_<NID>`. Import stubs become library functions.
- Gives **imported variables** a slot in an `extern` segment and patches every
  use of them (from the import reference tables), so they show up as named
  symbols with cross-references.
- Applies **relocations** (all compact `PT_SCE_RELA` formats) and records them
  as fixups: relocated data becomes offsets, and the database can be rebased.
  Rebasing re-encodes MOVW/MOVT immediates correctly, which IDA's generic
  fixup handling does not.
- Applies **prototypes** (with parameter names) to imports and exports from type
  libraries built from vita-headers and the C library headers: user-mode
  modules get `vita_user.til`, kernel modules `vita_kernel.til` as well.
- Finds function starts in the **ARM unwind tables** (`.ARM.exidx`).
- Applies structure types to the module info, import and export tables, and
  the process parameters. The listing header shows the linked SDK objects.

## Install

    ./install.sh

This symlinks `vita_loader.py` into `~/.idapro/loaders` (or `$IDAUSR/loaders`).
The loader finds the `vita_ida` package through the symlink, so edits to the
checkout take effect the next time a file is opened.

Extra NID names can go in `~/.idapro/vita_nids.txt`, one `NID name` per line;
they take priority over the bundled database.

## Tools

These run without IDA:

    tools/dump_module.py eboot.bin --symbols   # what the parsers see
    tools/self2elf.py eboot.bin                # SELF -> ELF
    tools/gen_nids.py refs/vita-headers        # rebuild vita_ida/data/nids.json
    tools/build_til.py refs/vita-headers       # rebuild vita_ida/data/vita_*.til (needs IDA's
                                               # tilib and VitaSDK)

## Layout

    vita_loader.py        IDA entry point (accept_file, load_file, move_segm)
    vita_ida/formats/     file formats, pure Python, no IDA imports
    vita_ida/ida/         everything that touches the IDA database
    vita_ida/nids.py      NID lookup
    vita_ida/data/        generated: NID database and type libraries
    tools/                command-line tools
    tests/                pytest

## Development

    uv venv .venv && uv pip install --python .venv/bin/python pytest pyyaml
    .venv/bin/python -m pytest

The tests build a small homebrew program with [VitaSDK](https://vitasdk.org)
(`$VITASDK` or `~/vitasdk`) and are skipped without it.
