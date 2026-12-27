#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive an isolated callback-completion caller from fault-controls runtime102."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "arch/x86_64/disk_init_fault_controls_candidate_boot.S"
TARGET = ROOT / "arch/x86_64/disk_init_callback_complete_v1_boot.S"
ORIGINAL_SHA256 = "71a4ee3e3101c829bd54d4ffd3494f5b361561f7e2d4549ef678d84856bd0d07"
EXPORT = "native_disk_init_callback_complete_v1"
OLD_DISPATCH = """callback_dispatch_arguments_site:
    movq %rax,%r9
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $512,%ecx
    movq %rdi,%r8
callback_dispatch_call_site:
    call native_disk_init_callback_dispatch
callback_dispatch_call_return:
callback_dispatch_action_site:
    cmpq $16,%rax
    je process_exit
callback_dispatch_action_return:
    testq %rax,%rax
    jne fatal_status
callback_dispatch_guard_return:
"""
NEW_DISPATCH = """callback_complete_arguments_site:
    movq %rax,%rcx
    movq captured_frame(%rip),%rdi
    leaq exec_fetch_context(%rip),%rsi
    leaq process_state(%rip),%rdx
    leaq __kernel_start(%rip),%r8
    leaq __kernel_end(%rip),%r9
callback_complete_call_site:
    call native_disk_init_callback_complete_v1
callback_complete_call_return:
callback_complete_action_site:
    cmpq $16,%rax
    je process_exit
callback_complete_action_return:
    testq %rax,%rax
    jne fatal_status
callback_complete_guard_return:
"""
OLD_EXIT = """process_exit:
exit_publish_arguments_site:
    leaq process_state(%rip),%rdi
    movl $32,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $512,%ecx
exit_publish_call_site:
    call native_disk_init_exit_publish
exit_publish_call_return:
    testq %rax,%rax
    jne fatal_status
exit_publish_guard_return:
"""
NEW_EXIT = """process_exit:
    /* The native completion owner has published the terminal record. */
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def derive(raw):
    require(sha(raw) == ORIGINAL_SHA256, "fault-controls parent source changed")
    text = raw.decode("utf-8")
    for old in (OLD_DISPATCH, OLD_EXIT):
        require(text.count(old) == 1, "original caller span is not unique")
    return text.replace(OLD_DISPATCH, NEW_DISPATCH).replace(OLD_EXIT, NEW_EXIT).encode()


def inspect(raw, parent):
    expected = derive(parent)
    require(raw == expected, "callback-completion candidate differs from derivation")
    inverse = raw.decode().replace(NEW_DISPATCH, OLD_DISPATCH).replace(NEW_EXIT, OLD_EXIT).encode()
    require(inverse == parent, "complete caller inverse differs")
    require(raw.count(b"    call " + EXPORT.encode() + b"\n") == 1,
            "candidate must call the new native owner exactly once")
    require(b"    call native_disk_init_callback_dispatch\n" not in raw and
            b"    call native_disk_init_exit_publish\n" not in raw,
            "old direct callback/exit calls remain")
    require(raw.count(b"    call ") + 1 == parent.count(b"    call "),
            "caller must remove exactly one assembly CALL")
    for boundary in (b"fatal_trap:\n", b".section .rodata,", b".section .data,", b".section .bss,"):
        require(raw.split(boundary, 1)[1] == parent.split(boundary, 1)[1],
                "fault transport or storage layout changed")
    return {
        "parent_sha256": sha(parent), "candidate_sha256": sha(raw),
        "parent_assembly_calls": parent.count(b"    call "),
        "candidate_assembly_calls": raw.count(b"    call "),
        "complete_inverse_equal": True, "machine_argument_words": 6,
        "bridge_classification_bits": 32, "action_comparison_bits": 64,
        "exit_publication_in_hia": True, "data_and_bss_unchanged": True,
        "saved_register_epilogue_unchanged": True,
        "runtime_qualified": False, "guest_executions": 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", nargs="?", const=TARGET, type=Path)
    group.add_argument("--output", type=Path)
    args = parser.parse_args()
    parent = ORIGINAL.read_bytes()
    if args.check is not None:
        print(json.dumps(inspect(args.check.read_bytes(), parent), sort_keys=True))
    else:
        raw = derive(parent)
        inspect(raw, parent)
        with args.output.open("xb") as stream:
            stream.write(raw)


if __name__ == "__main__":
    main()
