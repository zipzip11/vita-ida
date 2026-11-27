#!/usr/bin/env python3
"""Build vita_ida/data/nids.json from the vita-headers NID database.

    tools/gen_nids.py [path/to/vita-headers]      (default: refs/vita-headers)

vita-headers keeps one YAML file per module and firmware version under db/<fw>/.
Every firmware directory is read; for the same library and NID, newer firmware
wins. The output maps library NID -> library name and its function and variable
NIDs, which is what the loader looks names up in.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "vita_ida" / "data" / "nids.json"


def firmware_key(directory: pathlib.Path) -> tuple:
    """Sort firmware directories oldest first: '0.931' < '0.990' < '360' < '363'."""
    name = directory.name
    if "." in name:
        major, minor = name.split(".", 1)
        return (int(major), int(minor))
    return (int(name[0]), int(name[1:]))


def git_revision(path: pathlib.Path) -> str:
    try:
        return subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def read_database(headers: pathlib.Path) -> dict[int, dict]:
    libraries: dict[int, dict] = {}
    directories = sorted((d for d in (headers / "db").iterdir() if d.is_dir()), key=firmware_key)
    for directory in directories:
        for path in sorted(directory.glob("*.yml")):
            document = yaml.safe_load(path.read_text()) or {}
            for module_name, module in (document.get("modules") or {}).items():
                for library_name, library in (module.get("libraries") or {}).items():
                    nid = int(library["nid"])
                    entry = libraries.setdefault(nid, {
                        "name": library_name,
                        "module": module_name,
                        "kernel": bool(library.get("kernel", False)),
                        "functions": {},
                        "variables": {},
                    })
                    entry["name"] = library_name
                    for kind in ("functions", "variables"):
                        for symbol, symbol_nid in (library.get(kind) or {}).items():
                            entry[kind][int(symbol_nid)] = symbol
    return libraries


def to_json(libraries: dict[int, dict], revision: str) -> dict:
    def hex_keys(table: dict[int, str]) -> dict[str, str]:
        return {f"0x{nid:08X}": table[nid] for nid in sorted(table)}

    return {
        "source": f"vitasdk/vita-headers {revision}",
        "libraries": {
            f"0x{nid:08X}": {**library, "functions": hex_keys(library["functions"]),
                             "variables": hex_keys(library["variables"])}
            for nid, library in sorted(libraries.items())
        },
    }


def main() -> int:
    headers = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "refs" / "vita-headers"
    if not (headers / "db").is_dir():
        print(f"{headers} does not look like a vita-headers checkout (no db/ directory)", file=sys.stderr)
        return 1

    libraries = read_database(headers)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(to_json(libraries, git_revision(headers)), indent=1) + "\n")

    symbols = sum(len(lib["functions"]) + len(lib["variables"]) for lib in libraries.values())
    print(f"wrote {OUTPUT.relative_to(ROOT)}: {len(libraries)} libraries, {symbols} symbols")
    return 0


if __name__ == "__main__":
    sys.exit(main())
