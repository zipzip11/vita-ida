"""NID (name ID) lookup.

Vita modules import and export symbols by NID, a 32-bit hash of the symbol name,
grouped into libraries that have NIDs of their own. Names are looked up in the
library first; failing that, in every library, as long as all libraries that know
the NID agree on its name (NIDs are hashes, so a few collide).
"""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass, field

BUNDLED_DATABASE = pathlib.Path(__file__).resolve().parent / "data" / "nids.json"


@dataclass
class NidLibrary:
    name: str
    kernel: bool = False
    functions: dict[int, str] = field(default_factory=dict)
    variables: dict[int, str] = field(default_factory=dict)

    def symbol_name(self, nid: int) -> str | None:
        return self.functions.get(nid) or self.variables.get(nid)


class NidDatabase:
    def __init__(self, libraries: dict[int, NidLibrary] | None = None, source: str = ""):
        self.libraries = libraries or {}
        self.source = source
        self._by_nid = self._index_by_nid()
        self._overrides: dict[int, str] = {}  # names added by the user, looked up first

    def _index_by_nid(self) -> dict[int, str | None]:
        """NID -> name across all libraries; None where libraries disagree."""
        index: dict[int, str | None] = {}
        for library in self.libraries.values():
            for table in (library.functions, library.variables):
                for nid, name in table.items():
                    if nid in index and index[nid] != name:
                        index[nid] = None
                    else:
                        index.setdefault(nid, name)
        return index

    @classmethod
    def load(cls, path: str | pathlib.Path) -> NidDatabase:
        document = json.loads(pathlib.Path(path).read_text())
        libraries = {}
        for library_nid, entry in document["libraries"].items():
            libraries[int(library_nid, 16)] = NidLibrary(
                name=entry["name"],
                kernel=entry.get("kernel", False),
                functions={int(nid, 16): name for nid, name in entry.get("functions", {}).items()},
                variables={int(nid, 16): name for nid, name in entry.get("variables", {}).items()},
            )
        return cls(libraries, document.get("source", str(path)))

    @classmethod
    def load_bundled(cls) -> NidDatabase:
        if not BUNDLED_DATABASE.exists():
            return cls()
        return cls.load(BUNDLED_DATABASE)

    def add_names(self, names: dict[int, str]) -> None:
        """Add library-less names (e.g. from a user's 'NID name' text file); they win over lookups."""
        self._overrides.update(names)

    def library_name(self, library_nid: int) -> str | None:
        library = self.libraries.get(library_nid)
        return library.name if library else None

    def symbol_name(self, library_nid: int, nid: int) -> str | None:
        if nid in self._overrides:
            return self._overrides[nid]
        library = self.libraries.get(library_nid)
        if library is not None:
            name = library.symbol_name(nid)
            if name:
                return name
        return self._by_nid.get(nid)


def read_text_names(path: str | pathlib.Path) -> dict[int, str]:
    """Read a 'NID name' per line text file."""
    names = {}
    for line in pathlib.Path(path).read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2 and not line.lstrip().startswith("#"):
            try:
                names[int(parts[0], 16)] = parts[1]
            except ValueError:
                continue
    return names
