#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the GS/SYSCALL-owner bootstrap from the immutable runtime97 input."""
from __future__ import annotations
import argparse,hashlib,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Bootstrap source derivation requires assertions')
ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=ROOT/'arch/x86_64/disk_init_boot.S'
TARGET=ROOT/'arch/x86_64/disk_init_syscall_start_boot.S'
ORIGINAL_SHA256='f6b7ed3d7cfb9de52354be979fbdbe641915420b65049f3eab8c6f4a57de6e99'
OLD="gs_arguments_site:\n    leaq gs_descriptor(%rip),%rdi\n    leaq syscall_callback(%rip),%rsi\n    leaq syscall_top(%rip),%rdx\ngs_call_site:\n    call native_vfs_syscall_gs\ngs_call_return:\n    testq %rax,%rax\n    jne fatal_status\n    leaq gdt(%rip),%rdi\n    leaq native_syscall_capture(%rip),%rsi\n    movabsq $HIGH_ALIAS,%rax\n    addq %rax,%rsi\n    xorl %edx,%edx\n    xorl %ecx,%ecx\n    xorl %r8d,%r8d\n    movl $0xd00,%r9d\nsetup_call_site:\n    call native_syscall_setup\nsetup_call_return:\n    testq %rax,%rax\n    jne fatal_status\n"
NEW="syscall_start_arguments_site:\n    leaq gs_descriptor(%rip),%rdi\n    leaq syscall_callback(%rip),%rsi\n    leaq syscall_top(%rip),%rdx\n    leaq gdt(%rip),%rcx\n    leaq native_syscall_capture(%rip),%r8\nsyscall_start_call_site:\n    call native_disk_init_syscall_start\nsyscall_start_call_return:\n    testq %rax,%rax\n    jne fatal_status\nsyscall_start_guard_return:\n"

def source():
    raw=ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA256,'original bootstrap source pin'
    text=raw.decode('utf-8')
    assert text.count(OLD)==1,'original GS/SYSCALL block'
    result=text.replace(OLD,NEW).encode('utf-8')
    for label in ('gs_arguments_site:','gs_call_site:','gs_call_return:',
                  'setup_call_site:','setup_call_return:'):
        assert label.encode() not in result
    assert result.count(b'    call native_disk_init_syscall_start\n')==1
    return result

def check(path=TARGET):
    expected=source()
    assert Path(path).read_bytes()==expected,'derived bootstrap bytes'
    return dict(original_sha256=ORIGINAL_SHA256,derived_sha256=hashlib.sha256(expected).hexdigest(),
                derived_bytes=len(expected),one_startup_coordinator_call=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--check',nargs='?',const=TARGET,type=Path)
    g.add_argument('--output',type=Path)
    a=p.parse_args()
    if a.check is not None:
        print(json.dumps(check(a.check),sort_keys=True))
    else:
        a.output.write_bytes(source())

if __name__=='__main__':main()
