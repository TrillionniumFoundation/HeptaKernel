#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive timer activation transport from the immutable runtime98 bootstrap."""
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
import author_disk_init_syscall_start_boot as previous
ORIGINAL=ROOT/'arch/x86_64/disk_init_syscall_start_boot.S'
TARGET=ROOT/'arch/x86_64/disk_init_timer_activate_boot.S'
ORIGINAL_SHA256='6f6ea11bc4c075632e27806865100af597713b19bd2b9a913b8f7abb2e6ca6e4'
OLD="timer_start_count_site:\n    incq timer_start_state(%rip)\ntimer_start_arguments_site:\n    leaq irq_state(%rip),%rdi\n    leaq gs_descriptor(%rip),%rsi\n    leaq irq_top(%rip),%rdx\ntimer_start_call_site:\n    call native_disk_init_timer_start\ntimer_start_call_return:\n    movq %rax,timer_start_state+8(%rip)\n    testq %rax,%rax\n    jne fatal_status\ntimer_start_guard_return:\n"
NEW="timer_activate_arguments_site:\n    leaq timer_start_state(%rip),%rdi\n    movl $16,%esi\n    leaq irq_state(%rip),%rdx\n    leaq gs_descriptor(%rip),%rcx\n    leaq irq_top(%rip),%r8\ntimer_activate_call_site:\n    call native_disk_init_timer_activate\ntimer_activate_call_return:\n    testq %rax,%rax\n    jne fatal_status\ntimer_activate_guard_return:\n"

def source():
    previous.check(ORIGINAL)
    raw=ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA256,'runtime98 bootstrap source pin'
    text=raw.decode('utf-8')
    assert text.count(OLD)==1,'original timer startup block'
    result=text.replace(OLD,NEW).encode('utf-8')
    for label in ('timer_start_count_site:','timer_start_arguments_site:',
                  'timer_start_call_site:','timer_start_call_return:','timer_start_guard_return:'):
        assert label.encode() not in result
    assert b'    call native_disk_init_timer_start\n' not in result
    assert result.count(b'    call native_disk_init_timer_activate\n')==1
    assert result.count(b'    call ')==raw.count(b'    call ')==25
    return result

def check(path=TARGET):
    expected=source()
    assert Path(path).read_bytes()==expected,'derived timer bootstrap bytes'
    return dict(original_sha256=ORIGINAL_SHA256,derived_sha256=hashlib.sha256(expected).hexdigest(),
        derived_bytes=len(expected),one_timer_coordinator_call=True,
        original_assembly_calls=25,derived_assembly_calls=25,
        assembly_timer_count_and_status_writes_removed=True,
        full64_refusal_before_phase11_and_user_entry=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check',nargs='?',const=TARGET,type=Path)
    group.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.check is not None:
        print(json.dumps(check(args.check),sort_keys=True))
    else:
        args.output.write_bytes(source())

if __name__=='__main__':main()
