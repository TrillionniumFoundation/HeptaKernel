#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive callback-dispatch transport from the immutable runtime100 bootstrap."""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Bootstrap source derivation requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_loader_alias_start_boot as previous
ORIGINAL=ROOT/'arch/x86_64/disk_init_loader_alias_start_boot.S'
TARGET=ROOT/'arch/x86_64/disk_init_callback_dispatch_boot.S'
ORIGINAL_SHA256='8b1f9b80284c3d55e667f7081e8a0b847ea94c8f0c27dd6cbb963d08d422dbee'
OLD="bridge_call_return:\n    cmpl $16,%eax\n    je process_exit\n    testl %eax,%eax\n    jne fatal_status\ncallback_finish_arguments_site:\n    movq captured_frame(%rip),%rdi\n    movl $160,%esi\n    leaq exec_fetch_context(%rip),%rdx\n    movl $512,%ecx\n    movq %rdi,%r8\ncallback_finish_call_site:\n    call native_disk_init_callback_finish\ncallback_finish_call_return:\n    testq %rax,%rax\n    jne fatal_status\ncallback_finish_guard_return:\n"
NEW="bridge_call_return:\ncallback_dispatch_arguments_site:\n    /* Keep every bridge-result bit before materializing the original roots. */\n    movq %rax,%r9\n    movq captured_frame(%rip),%rdi\n    movl $160,%esi\n    leaq exec_fetch_context(%rip),%rdx\n    movl $512,%ecx\n    movq %rdi,%r8\ncallback_dispatch_call_site:\n    call native_disk_init_callback_dispatch\ncallback_dispatch_call_return:\ncallback_dispatch_action_site:\n    cmpq $16,%rax\n    je process_exit\ncallback_dispatch_action_return:\n    testq %rax,%rax\n    jne fatal_status\ncallback_dispatch_guard_return:\n"


def source():
    previous.check(ORIGINAL)
    raw=ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA256,'runtime100 bootstrap source pin'
    text=raw.decode('utf-8')
    assert text.count(OLD)==1,'original bridge result and callback completion block'
    result=text.replace(OLD,NEW).encode('utf-8')
    for removed in (b'callback_finish_arguments_site:',b'callback_finish_call_site:',
                    b'callback_finish_call_return:',b'callback_finish_guard_return:',
                    b'    call native_disk_init_callback_finish\n'):
        assert removed not in result
    assert result.count(b'    call native_disk_init_callback_dispatch\n')==1
    assert result.count(b'    call ')==raw.count(b'    call ')==25
    assert result.split(b'callback_finish_restore_frame_site:\n',1)[1]==raw.split(b'callback_finish_restore_frame_site:\n',1)[1]
    assert result.split(b'bridge_call_return:\n',1)[0]==raw.split(b'bridge_call_return:\n',1)[0]
    return result


def check(path=TARGET):
    expected=source()
    assert Path(path).read_bytes()==expected,'derived callback dispatch bootstrap bytes'
    return dict(original_sha256=ORIGINAL_SHA256,
        derived_sha256=hashlib.sha256(expected).hexdigest(),derived_bytes=len(expected),
        original_assembly_calls=25,derived_assembly_calls=25,
        one_callback_dispatch_call=True,assembly_direct_callback_finish_calls=0,
        complete_bridge_rax_copied_to_r9_before_root_materialization=True,
        original_finish_roots_and_frame_scalar_preserved=True,
        machine_argument_words=6,terminal_action_comparison_bits=64,
        original_process_exit_owner_preserved=True,full64_refusal_guard=True,
        captured_frame_reload_and_saved_register_epilogue_unchanged=True,
        native_runtime_integration_required=True,guest_executions=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check',nargs='?',const=TARGET,type=Path)
    group.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.check is not None:print(json.dumps(check(args.check),sort_keys=True))
    else:args.output.write_bytes(source())


if __name__=='__main__':main()
