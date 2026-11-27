"""Linking a module's image: relocations become fixups."""

from __future__ import annotations

from vita_ida.formats.linking import ABSOLUTE_TYPES, link
from vita_ida.formats.module import load_module


def test_relocations_become_fixups_and_leave_bytes_alone(homebrew):
    module = load_module(homebrew["fself"].read_bytes())
    before = {index: bytes(segment.data) for index, segment in module.image.segments.items()}
    result = link(module)
    assert not result.warnings and not result.extern_slots  # no imported variables

    absolute = [r for r in module.relocations if r.type in ABSOLUTE_TYPES and r.symbol_segment is not None]
    assert len(result.fixups) == len(absolute)
    assert {(f.address, f.target) for f in result.fixups} == {(r.address, r.target) for r in absolute}
    assert all(not fixup.external for fixup in result.fixups)
    for index, segment in module.image.segments.items():
        assert bytes(segment.data) == before[index]
