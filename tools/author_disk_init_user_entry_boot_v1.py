#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the two real HIA user-entry state calls from runtime104 assembly."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_disk_init_memory_commit_boot_v1 as previous
import author_disk_init_user_entry_v1 as owner

ORIGINAL = previous.TARGET
TARGET = ROOT / "arch/x86_64/disk_init_user_entry_boot_v1.S"
ORIGINAL_SHA256 = "d42e08661eb40d68c593b87de1dad3d8d1c7da36a1c4b2c98d5c287e5957c485"
OLD_BEGIN = """    PHASE 11
    incq runtime_state+13*8(%rip)
    leaq initial_frame(%rip),%rdi
"""
NEW_BEGIN = """    /* HIA publishes phase 11 and the complete wrapped entry count. */
user_entry_begin_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $512,%esi
    xorl %edx,%edx
user_entry_begin_call_site:
    call native_disk_init_user_entry_state
user_entry_begin_call_return:
    testq %rax,%rax
    jne fatal_status
user_entry_begin_guard_return:
    leaq initial_frame(%rip),%rdi
"""
OLD_RETURN = """enter_call_return:
    PHASE 14
    movq $1,%rax
    jmp fatal_status
"""
NEW_RETURN = """enter_call_return:
    /* Unexpected terminal return retains the original fatal status one. */
user_entry_return_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $512,%esi
    movl $1,%edx
user_entry_return_call_site:
    call native_disk_init_user_entry_state
user_entry_return_call_return:
    jmp fatal_status
"""


def inverse(raw):
    text = raw.decode()
    assert text.count(NEW_BEGIN) == text.count(NEW_RETURN) == 1
    return text.replace(NEW_BEGIN, OLD_BEGIN).replace(NEW_RETURN, OLD_RETURN).encode()


def source():
    previous.check()
    owner.check()
    raw = ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == ORIGINAL_SHA256
    text = raw.decode()
    assert text.count(OLD_BEGIN) == text.count(OLD_RETURN) == 1
    assert text.count("    call ") == 27
    result = text.replace(OLD_BEGIN, NEW_BEGIN).replace(OLD_RETURN, NEW_RETURN).encode()
    assert inverse(result) == raw and result.count(b"    call ") == 29
    assert b"    PHASE 11\n" not in result and b"    PHASE 14\n" not in result
    assert b"    incq runtime_state+13*8(%rip)\n" not in result
    assert result.count(b"    call native_disk_init_user_entry_state\n") == 2
    assert result.count(b"    call native_enter_user\n") == 1
    assert result.split(b".section .rodata,", 1)[1] == raw.split(b".section .rodata,", 1)[1]
    return result


def check(path=TARGET):
    expected = source()
    assert Path(path).read_bytes() == expected
    return dict(schema="heptakernel.disk-init-user-entry-boot-derivation.v1",
                status="SOURCE_DERIVATION_PASS", original_sha256=ORIGINAL_SHA256,
                original=str(ORIGINAL), candidate=str(Path(path).resolve()),
                candidate_sha256=hashlib.sha256(expected).hexdigest(), bytes=len(expected),
                exact_reversible_edits=2, complete_source_inverse=True,
                original_assembly_calls=27, current_assembly_calls=29,
                original_architectural_terminal="native_enter_user", added_export=owner.EXPORT,
                removed_assembly_phase_values=[11, 14], removed_assembly_counter_offset=104,
                runtime_bytes=512, original_data_and_bss_source_preserved=True,
                original_initial_frame_pointer_preserved=True, original_fatal_destination_preserved=True,
                final_elf_argument_call_target_and_stack_binding_required=True,
                native_runtime_integration_qualified=False, default_runtime_installed=False,
                guest_executions=0, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--check", nargs="?", const=TARGET, type=Path)
    args = parser.parse_args()
    if args.output:
        with args.output.open("xb") as stream: stream.write(source())
        result = check(args.output)
    else:
        result = check(args.check)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__": main()
