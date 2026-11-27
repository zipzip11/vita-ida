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

## Requirements

IDA Pro 9 with IDAPython (Python 3.10 or later). Developed and tested with
IDA 9.5. The loader has no other dependencies.

## Install

On Linux and macOS:

    ./install.sh

This symlinks `vita_loader.py` into `~/.idapro/loaders` (or `$IDAUSR/loaders`).
The loader finds the `vita_ida` package through the symlink, so updating the
checkout updates the loader.

On Windows, copy (or symlink) both `vita_loader.py` and the `vita_ida` folder
into `%APPDATA%\Hex-Rays\IDA Pro\loaders`.

Then open a Vita file in IDA and pick "PlayStation Vita ELF" or "PlayStation
Vita SELF" in the load dialog (it is listed first).

### Extra names

NIDs missing from the bundled database can be named in a `vita_nids.txt` file
in the IDA user directory (`~/.idapro` on Linux and macOS,
`%APPDATA%\Hex-Rays\IDA Pro` on Windows): one `NID name` pair per line, e.g.
`0x935CD196 module_start`. These names take priority over the bundled ones.

## Limitations

- Encrypted SELFs cannot be loaded; decrypt them on a console first.
- Relocations in program headers of type `0x700000A4` (an older format) and
  imported TLS variables are not supported; the loader warns when it meets them.
- Names and prototypes are only as complete as vita-headers: kernel libraries
  in particular have many unnamed NIDs.

## Tools

    tools/dump_module.py eboot.bin --symbols   # what the parsers see, without IDA
    tools/self2elf.py eboot.bin                # extract the ELF from a SELF

To regenerate the bundled data from a vita-headers checkout:

    tools/gen_nids.py path/to/vita-headers     # vita_ida/data/nids.json (needs PyYAML)
    tools/build_til.py path/to/vita-headers    # vita_ida/data/vita_*.til (needs IDA's
                                               # tilib, $IDADIR, and VitaSDK)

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

## Acknowledgements

- [vita-headers](https://github.com/vitasdk/vita-headers): the NID database and
  headers behind the bundled names and types (see `THIRD_PARTY_NOTICES.md`).
- [Vita3K](https://github.com/Vita3K/Vita3K) and
  [vita-toolchain](https://github.com/vitasdk/vita-toolchain): references for
  the relocation and module formats.

## License

MIT; see `LICENSE`. The bundled data derived from vita-headers and newlib is
covered by their licenses; see `THIRD_PARTY_NOTICES.md`.
