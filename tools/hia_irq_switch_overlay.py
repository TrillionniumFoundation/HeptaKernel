"""Additive CPL3 IRQ capture and callback-selected raw-frame return.

The unchanged IRQ-user author supplies the capture, descriptor and frame
guards.  This separate profile replaces only its status/original-stack return
with a checked callback-selected frame.  The compiler emits the machine code;
the independent GNU-as specification is used only for qualification.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import patch

_spec = importlib.util.spec_from_file_location(
    "heptakernel_irq_switch_base", Path(__file__).with_name("hia_irq_user_overlay.py"))
_base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_base)
_base_extend_source = _base.extend_source

PROFILE = "hepta.hia.program.irq-switch.v1"
WORD = "x86.irq.dispatch_task"
EFFECTS = _base.EFFECTS
ALLOWED_FLAGS = _base.ALLOWED_FLAGS
REQUIRED_FLAGS = _base.REQUIRED_FLAGS
RAW_REQUIRED_FLAGS = _base.RAW_REQUIRED_FLAGS
INSTRUCTION_CAPACITY = _base.INSTRUCTION_CAPACITY
_REGISTERS = _base._REGISTERS

_SAME_FRAME_RETURN = """    # RSP equals the already checked, 16-byte-aligned raw-frame pointer.
    # CALL uses the owned stack below it. The callback returns only a status.
    emit(o, w, 0xff)
    emit(o, w, 0xd0)
    irq_user_reg(o, w, 0x85, 0, 0)
    irq_user_guard(o, w, 4)
    # Derive the original frame from the restored ABI stack, never from RAX.
    irq_user_reg(o, w, 0x89, 4, 0)
    irq_user_frame_check(o, w)
"""

_SELECTED_FRAME_RETURN = """    # CALL retains the original owned stack. RAX returns the destination's
    # complete, owned raw160 frame, mapped in the callback-selected CR3.
    emit(o, w, 0xff)
    emit(o, w, 0xd0)
    # Check geometry, kernel IF/selectors and every saved return field before
    # changing RSP. The callback retains the original stack through this check.
    irq_user_frame_check(o, w)
    irq_user_reg(o, w, 0x89, 0, 4)
"""


def extend_source(source, replace_once):
    source = _base_extend_source(source, replace_once)
    source = replace_once(source, _SAME_FRAME_RETURN, _SELECTED_FRAME_RETURN)
    source = source.replace(_base.PROFILE, PROFILE).replace(_base.WORD, WORD)
    return source.replace("irq_user_", "irq_switch_")


def candidate_source(upstream):
    # Keep the predecessor's token assignment and authoring sequence. The
    # generated compiler has its own fresh profile and operation tokens.
    original_profile, original_word = _base.PROFILE, _base.WORD

    def extension(source, replace_once):
        result = _base_extend_source(source, replace_once)
        result = replace_once(result, _SAME_FRAME_RETURN, _SELECTED_FRAME_RETURN)
        return (result.replace(original_profile, PROFILE)
                .replace(original_word, WORD).replace("irq_user_", "irq_switch_"))

    with patch.multiple(_base, PROFILE=PROFILE, WORD=WORD, extend_source=extension):
        return _base.candidate_source(upstream)


def program(*, profile=PROFILE, effects=EFFECTS, params="", operation=None,
            terminator="trap user", returns="", module="selfhost_elf",
            exports="f0", extra=""):
    return _base.program(profile=profile, effects=effects, params=params,
        operation=operation if operation is not None else f"  _ = {WORD}()\n",
        terminator=terminator, returns=returns, module=module,
        exports=exports, extra=extra)


def _once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("IRQ-switch oracle anchor is not unique")
    return source.replace(old, new, 1)


# This mnemonic specification is never passed to the native compiler.
ORACLE = _once(_base.ORACLE,
    "call *%rax\ntestq %rax,%rax\nguard jz\nmovq %rsp,%rax\n", "call *%rax\n")
ORACLE = _once(ORACLE, "popq %r15\n", "movq %rax,%rsp\npopq %r15\n")
ORACLE = ORACLE.replace("irq_user_oracle", "irq_switch_oracle")
