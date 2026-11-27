#!/usr/bin/env python3
"""Build vita_ida/data/vita_user.til and vita_kernel.til from vita-headers.

    tools/build_til.py [path/to/vita-headers]      (default: refs/vita-headers)

Runs IDA's tilib with its clang parser for an ARMv7-A EABI target. Needs IDA
($IDADIR or /opt/ida-pro) and VitaSDK ($VITASDK or ~/vitasdk), whose C library
headers give the prototypes of the functions SceLibc exports. The type libraries
hold the prototypes of the Vita's library functions, with parameter names, and
every type they use.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "vita_ida" / "data"

# User-mode code calls SceLibc, which exports the standard C library. Kernel code
# uses SceSysclib instead, whose header redeclares some of these.
C_LIBRARY_HEADERS = ["stdio.h", "stdlib.h", "string.h", "math.h", "ctype.h", "wchar.h", "time.h",
                     "setjmp.h", "locale.h", "stdarg.h"]

LIBRARIES = {
    "vita_user": ("PlayStation Vita user-mode libraries (vita-headers)", C_LIBRARY_HEADERS + ["vitasdk.h"]),
    "vita_kernel": ("PlayStation Vita kernel-mode libraries (vita-headers)", ["vitasdkkern.h"]),
}

# -Ca shorthand, one character per setting: compiler GNU, small memory model,
# 4-byte pointers, natural alignment, then sizeof bool, enum, int, short, long,
# long long, cdecl, 32-bit, and 8-byte scalars aligned to 8 in structures (EABI).
COMPILER = "-Cags40144248c3n"


def run_tilib(tilib: pathlib.Path, name: str, title: str, headers: list[str],
              include_dirs: list[pathlib.Path]) -> None:
    output = OUTPUT / f"{name}.til"
    with tempfile.TemporaryDirectory() as work:
        umbrella = pathlib.Path(work) / f"{name}.h"
        umbrella.write_text("".join(f"#include <{header}>\n" for header in headers))
        command = [
            str(tilib), "-c", "-TC", COMPILER, "-CD8",
            "-CT--target=armv7a-none-eabi", "-CT-nostdinc",
            *(f"-CT-I{directory}" for directory in include_dirs),
            "-D__vita__", f"-h{umbrella}", f"-t{title}", str(output),
        ]
        result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0 or not output.exists():
        sys.stderr.write(result.stdout + result.stderr)
        raise SystemExit(f"tilib failed for {name}")

    listing = subprocess.run([str(tilib), "-lS", str(output)], capture_output=True, text=True).stdout
    symbols = sum(1 for line in listing.splitlines() if line.strip())
    print(f"wrote {output.relative_to(ROOT)} ({symbols} lines of symbols)")


def main() -> int:
    headers = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "refs" / "vita-headers"
    vitasdk = pathlib.Path(os.environ.get("VITASDK", pathlib.Path.home() / "vitasdk"))
    tilib = pathlib.Path(os.environ.get("IDADIR", "/opt/ida-pro")) / "tools" / "tilib" / "tilib"

    gcc_includes = sorted((vitasdk / "lib" / "gcc" / "arm-vita-eabi").glob("*/include"))
    include_dirs = [headers / "include", vitasdk / "arm-vita-eabi" / "include", *gcc_includes[-1:]]
    for path in [tilib, *include_dirs]:
        if not path.exists():
            raise SystemExit(f"missing {path}")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, (title, umbrella_headers) in LIBRARIES.items():
        run_tilib(tilib, name, title, umbrella_headers, include_dirs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
