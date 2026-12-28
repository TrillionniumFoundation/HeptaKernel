#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the cold memory-commit caller by two reversible source edits."""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory commit derivation requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_disk_init_paging_config_boot_v1 as previous
import author_disk_init_memory_commit_v1 as config

ORIGINAL = ROOT / "arch/x86_64/disk_init_paging_config_boot_v1.S"
TARGET = ROOT / "arch/x86_64/disk_init_memory_commit_boot_v1.S"
ORIGINAL_SHA256 = "9bf02b9926a4ba818371204ec6955b3bd8fc1f4032f56abdf10b78aec2ab383b"
PREVIOUS_AUTHOR_SHA256 = "28957660a4fd8d6c2d1ae45626eacce6ff1082821ae5fe38c4965c4e605ee363"
COMPONENT_SOURCE_SHA256 = "b579cd97ceabba8e027a2b6375ff747c152e3f6365d525a086ef993b38ef7ce8"
OLD_CALL = "    call native_disk_init_memory_admit\n"
NEW_CALL = "    call native_disk_init_memory_commit\n"
OLD_GUARD = """memory_call_return:
    testq %rax,%rax
    jne fatal_status
    PHASE 2
"""
NEW_GUARD = """memory_call_return:
    testq %rax,%rax
    jne fatal_status
"""
ARGUMENTS = """memory_arguments_site:
    xorl %edi,%edi
    movl $1048576,%esi
    leaq __kernel_end(%rip),%rdx
    movl $0x5df000,%ecx
    subq %rdx,%rcx
    leaq boot_request(%rip),%r8
    movl $184240,%r9d
memory_call_site:
"""

def inverse(raw: bytes) -> bytes:
    text = raw.decode("utf-8")
    assert text.count(NEW_CALL) == text.count(NEW_GUARD) == 1
    assert OLD_CALL not in text and "    PHASE 2\n" not in text
    return text.replace(NEW_CALL, OLD_CALL).replace(NEW_GUARD, OLD_GUARD).encode()

def source() -> bytes:
    assert hashlib.sha256(Path(previous.__file__).read_bytes()).hexdigest() == PREVIOUS_AUTHOR_SHA256
    previous.check(ORIGINAL)
    original = ORIGINAL.read_bytes()
    assert hashlib.sha256(original).hexdigest() == ORIGINAL_SHA256
    text = original.decode("utf-8")
    assert text.count(OLD_CALL) == text.count(OLD_GUARD) == text.count(ARGUMENTS) == 1
    assert text.count("    PHASE 2\n") == 1 and NEW_CALL not in text
    assert text.count("    call ") == 27
    assert ARGUMENTS + OLD_CALL + OLD_GUARD in text
    assert text.index("memory_rsp_capture_site:") < text.index(ARGUMENTS)
    assert text.index(OLD_GUARD) < text.index("memory_start_arguments_site:")
    config.check()
    component = config.SOURCE.read_bytes()
    assert hashlib.sha256(component).hexdigest() == COMPONENT_SOURCE_SHA256
    contract = config.contract(component)
    assert contract["parameters"] == ["readbuf", "readbuf", "mutbuf"]
    assert contract["exact_root_bytes"] == [1048576, None, 184240]
    assert contract["startup_phase"] == [48, 8] and contract["published_phase"] == 2
    assert contract["no_outer_shape_or_content_prevalidation"]
    assert contract["no_additional_writes_on_nonzero"]
    result = text.replace(OLD_CALL, NEW_CALL).replace(OLD_GUARD, NEW_GUARD).encode()
    assert inverse(result) == original
    assert result.count(b"    call ") == 27
    assert result.count(ARGUMENTS.encode()) == 1
    for phase in (11, 14):
        token = ("    PHASE %d\n" % phase).encode()
        assert result.count(token) == original.count(token) == 1
    assert result.split(b'.section .rodata,', 1)[1] == original.split(b'.section .rodata,', 1)[1]
    return result

def check(path=TARGET):
    candidate = Path(path)
    expected = source()
    assert candidate.read_bytes() == expected
    return dict(
        schema="heptakernel.disk-init-memory-commit-boot-derivation.v1",
        status="SOURCE_DERIVATION_PASS",
        original=str(ORIGINAL), candidate=str(candidate.resolve()),
        original_sha256=ORIGINAL_SHA256,
        original_author_sha256=PREVIOUS_AUTHOR_SHA256,
        derived_sha256=hashlib.sha256(expected).hexdigest(),
        derived_bytes=len(expected),
        component_source_sha256=COMPONENT_SOURCE_SHA256,
        exact_reversible_source_edits=2, complete_source_inverse=True,
        original_assembly_calls=27, derived_assembly_calls=27,
        replaced_call="native_disk_init_memory_admit",
        replacement_call="native_disk_init_memory_commit",
        removed_assembly_phase_values=[2], retained_assembly_phase_values=[11,14],
        root_bytes=[1048576, "__kernel_end..0x5df000", 184240],
        machine_argument_words=6, mutable_root="boot_request",
        startup_phase_offset=48, phase_pointer="runtime_state+16", published_phase=2,
        success_condition="unchanged provider complete u64 return equals zero",
        only_additional_success_write="startup[48:56] = 2",
        caller_full64_refusal_guard_preserved=True,
        all_other_caller_arguments_guards_and_initial_bytes_preserved=True,
        startup_root_does_not_expand_over_active_stacks=True,
        machine_scope="cold single BSP with interrupts disabled before PMM start",
        publication_timing="HIA publishes phase 2 after provider success and before wrapper return",
        instruction_timing_equivalent=False,
        final_elf_address_call_order_and_stack_binding_required=True,
        original_boot_unchanged=hashlib.sha256(ORIGINAL.read_bytes()).hexdigest()==ORIGINAL_SHA256,
        default_runtime_installed=False, native_runtime_integration_qualified=False,
        guest_executions=0, full_linux_acceptance="HOLD")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", nargs="?", const=TARGET, type=Path)
    mode.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.check is not None:
        report = check(args.check)
    else:
        raw = source()
        with args.output.open("xb") as stream:
            stream.write(raw)
        report = check(args.output)
    print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
