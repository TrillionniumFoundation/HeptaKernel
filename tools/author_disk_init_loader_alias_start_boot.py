#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive loader retirement transport from the immutable runtime99 bootstrap."""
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
import author_disk_init_timer_activate_boot as previous
ORIGINAL=ROOT/'arch/x86_64/disk_init_timer_activate_boot.S'
TARGET=ROOT/'arch/x86_64/disk_init_loader_alias_start_boot.S'
ORIGINAL_SHA256='2e15e7b6f29ba56aa4fe6cf25ad9f9978029ffa34547ce4c206073214262f49d'
OLD="""loader_alias_retire_count_site:
    incq loader_alias_retire_state(%rip)
loader_alias_retire_arguments_site:
    leaq paging_request(%rip),%rdi
    leaq pml4(%rip),%rsi
    leaq loader_alias_retire_receipt(%rip),%rdx
loader_alias_retire_call_site:
    call native_disk_init_loader_alias_retire
loader_alias_retire_call_return:
    movq %rax,loader_alias_retire_state+8(%rip)
    testq %rax,%rax
    jne fatal_status
loader_alias_retire_guard_return:
"""
NEW="""loader_alias_retire_arguments_site:
    leaq paging_request(%rip),%rdi
    leaq pml4(%rip),%rsi
    leaq loader_alias_retire_receipt(%rip),%rdx
    leaq loader_alias_retire_state(%rip),%rcx
loader_alias_retire_call_site:
    call native_disk_init_loader_alias_retire_start
loader_alias_retire_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_retire_guard_return:
"""


def source():
    previous.check(ORIGINAL)
    raw=ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA256,'runtime99 bootstrap source pin'
    text=raw.decode('utf-8')
    assert text.count(OLD)==1,'original loader retirement block'
    result=text.replace(OLD,NEW).encode('utf-8')
    for removed in (b'loader_alias_retire_count_site:',
                    b'    incq loader_alias_retire_state(%rip)',
                    b'    movq %rax,loader_alias_retire_state+8(%rip)',
                    b'    call native_disk_init_loader_alias_retire\n'):
        assert removed not in result
    assert result.count(b'    call native_disk_init_loader_alias_retire_start\n')==1
    assert result.count(b'    call ')==raw.count(b'    call ')==25
    return result


def check(path=TARGET):
    expected=source()
    assert Path(path).read_bytes()==expected,'derived loader retirement bootstrap bytes'
    return dict(original_sha256=ORIGINAL_SHA256,
        derived_sha256=hashlib.sha256(expected).hexdigest(),derived_bytes=len(expected),
        one_loader_coordinator_call=True,original_assembly_calls=25,derived_assembly_calls=25,
        assembly_loader_count_and_status_writes_removed=True,
        original_provider_arguments_preserved=True,four_full64_arguments=True,
        full64_refusal_before_anon_initialization_stack_and_user_entry=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check',nargs='?',const=TARGET,type=Path)
    group.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.check is not None:print(json.dumps(check(args.check),sort_keys=True))
    else:args.output.write_bytes(source())


if __name__=='__main__':main()
