"""Processor setup and ARM/Thumb mode handling.

IDA decodes ARM code in ARM or Thumb mode depending on the value of the "T"
segment register at each address. Vita code is almost entirely Thumb-2, so code
segments default to T=1, and every known function start gets its mode set
explicitly (import stubs are ARM, a few hundred functions per game are ARM).
"""

from __future__ import annotations

import ida_auto
import ida_ida
import ida_idp
import ida_segregs
import ida_typeinf


def configure_processor() -> None:
    ida_idp.set_processor_type("arm", ida_idp.SETPROC_LOADER)
    ida_ida.inf_set_app_bitness(32)
    # The Vita's CPU is a Cortex-A9 (ARMv7-A with NEON and VFPv3).
    ida_idp.process_config_directive('ARM_DEFAULT_ARCHITECTURE = "ARMv7-A"')
    ida_typeinf.set_compiler_id(ida_typeinf.COMP_GNU)


def thumb_register() -> int:
    return ida_idp.str2reg("T")


def default_to_thumb(segment) -> None:
    ida_segregs.set_default_sreg_value(segment, thumb_register(), 1)


def set_mode(ea: int, thumb: bool) -> None:
    """Decode code from ea onwards (up to the next mode change) as Thumb or ARM."""
    ida_segregs.split_sreg_range(ea, thumb_register(), 1 if thumb else 0, ida_segregs.SR_user)


def queue_function(ea: int) -> None:
    """Ask auto-analysis to make a function at ea (its mode must already be set)."""
    ida_auto.auto_make_proc(ea)
