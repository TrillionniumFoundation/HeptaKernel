# SPDX-License-Identifier: GPL-2.0-only
"""Bind a paired callback with only the mandatory call alignment word."""
from hashlib import sha256
import re

from disk_init_boot_observe import require
import check_disk_init_fault_stack as image_binding

SITE = "callback_direct_site"
PAIR = "callback_framepair_site"
SOURCE = "45ae093955fb4357f0023e733bfa8360f4ff4ffa4d4283b2cfcef1ff2d2375fb"
OBJECT = "6c01e64ed9472b12c3b9220474002648b14c25f4a2f0e6b230dd802fc6e1a613"
CALLEE_SAVES = ("rbx", "rbp", "r12", "r13", "r14", "r15")
# RBP has separate prologue, frame-access, LEAVE and RET checks in Analyzer.
OTHER_REGISTERS = re.compile(r"\b(?:rbx|ebx|bx|bl|bh|r1[2345](?:d|w|b)?)\b", re.I)
ENTRY = bytes.fromhex("48 83 ec 08")
RETURN = bytes.fromhex("48 83 c4 08 c3")


def source(pair):
    before, after = b'expected_rsp:u64 = const() {"value":4722464}', b'expected_rsp:u64 = const() {"value":4722512}'
    require(pair.count(before) == 1, "wrong paired callback input")
    data = pair.replace(before, after)
    require(sha256(data).hexdigest() == SOURCE, "direct frame HIA differs")
    return data


def compose(assembly):
    start = "syscall_callback:\n"
    pushes = "".join(f"    pushq %{name}\n" for name in CALLEE_SAVES)
    pops = "".join(f"    popq %{name}\n" for name in reversed(CALLEE_SAVES))
    old = start + pushes + "    subq $8,%rsp\n    cld\n"
    end = "callback_finish_restore_return:\n    addq $8,%rsp\n"
    require(assembly.count(old) == assembly.count(end + pops + "    ret\n") ==
            assembly.count(PAIR + ":") == 1, "changed paired callback boundary")
    # The exact architectural capture already executed CLD after saving the GPRs.
    return assembly.replace(old, start + SITE + ":\n    subq $8,%rsp\n").replace(end + pops, end)


def bind(image, s):
    start, end = s[SITE], s["callback_finish_restore_return"]
    require(start == s["syscall_callback"] == image["symbols"][SITE]["value"] and
            image["symbols"][SITE]["section"] == image["sections"][".text"]["index"] and
            PAIR in s and start + len(ENTRY) == s["callback_observe_arguments_site"] and
            end + len(RETURN) == s["callback_finish_return_end"] == s["trap_0" if "callback_halt_site" in s else "process_exit"] and
            image_binding.section_bytes(image, start, len(ENTRY)) == ENTRY and
            image_binding.section_bytes(image, end, len(RETURN)) == RETURN,
            "direct callback boundaries changed")


def check_instruction(instruction):
    require(not OTHER_REGISTERS.search(instruction.operands), "callee-save register use in direct path")
    if instruction.operation == "push":
        require(instruction.raw == b"\x55", "unexpected push on direct path")
    if instruction.operation == "pop":
        require(instruction.operands != "rbp", "unpaired RBP restore")


def audit(analyzer, instructions, symbols, capture, saved):
    require(tuple(saved) == CALLEE_SAVES and capture["callback_entry_debt"] == 168 and
            capture["captured_frame_bytes"] == 160 and
            capture["callback_return"] == symbols["native_syscall_capture"] + 0x178,
            "capture frame or call changed")
    # Analyzer has already rejected unsupported opcodes, unbalanced returns
    # and writes through a stack address outside the active frame. Inspect
    # all reachable native instructions, excluding the separate halt envelope.
    checked = 0
    end = symbols["stop_transfer_end"] if "stop_transfer_site" in symbols else symbols["halt_forever"] + 4
    for address in analyzer.decoded_reachable:
        if symbols["fatal_status"] <= address < end:
            continue
        check_instruction(instructions[address])
        checked += 1
    require(checked and symbols["native_disk_init_callback_frame"] in analyzer.decoded_reachable,
            "direct frame has no reachable owner")
    return dict(checked_instructions=checked, omitted_saves=list(CALLEE_SAVES), original_debt=224,
                call_debt=176, capture_return=capture["callback_return"])
