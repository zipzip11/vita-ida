#!/usr/bin/env python3
"""Extract the ELF from a decrypted PS Vita SELF (or a homebrew FSELF).

    tools/self2elf.py eboot.bin [eboot.elf]      (default output: <input>.elf)

The SELF must already be decrypted (e.g. by FAGDec on a console); encrypted SELFs
are refused. vita-ida's loader opens SELFs directly, so this is only needed for
other tools.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from vita_ida.formats.self import SelfError, self_to_elf  # noqa: E402


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    source = pathlib.Path(sys.argv[1])
    target = pathlib.Path(sys.argv[2]) if len(sys.argv) == 3 else source.with_name(source.name + ".elf")
    try:
        elf = self_to_elf(source.read_bytes())
    except SelfError as error:
        print(f"{source}: {error}", file=sys.stderr)
        return 1
    target.write_bytes(elf)
    print(f"wrote {target} ({len(elf)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
