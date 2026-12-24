#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a default-off directory route candidate from the exact default boot.

The existing boot source and its selected image are untouched. The new
candidate is deliberately not wired to a production target. Real workspace
claim, alias retirement, both activations and lease initialization must be
established by a separate boot qualification before enabling this route.
"""
from __future__ import annotations
import argparse,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'arch/x86_64/disk_init_callback_dispatch_boot.S'
TARGET=ROOT/'arch/x86_64/disk_init_callback_dispatch_directory_v1_boot.S'
BASE_SHA='06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8'
SELECTOR='native_directory_syscall_route_select_v1'
LEASE='native_directory_workspace327_lease'
DISPATCH='native_ext2_dir_whole_call_dispatch_v1'

def once(text,old,new):
    assert text.count(old)==1,old
    return text.replace(old,new)

def derive(source):
    assert hashlib.sha256(source).hexdigest()==BASE_SHA
    text=source.decode()
    text=once(text,'callback_observe_guard_return:\nbridge_arguments_site:\n',f'''callback_observe_guard_return:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    movq directory_route_enable(%rip),%rdx
.global directory_route_select_call
directory_route_select_call:
    call {SELECTOR}
    testq %rax,%rax
    jz bridge_arguments_site
    cmpq $1,%rax
    je directory_route_handler
    jmp fatal_status
bridge_arguments_site:
''')
    text=once(text,'callback_finish_return_end:\n',f'''callback_finish_return_end:

/* Opt-in only. The protected state and expected epoch must originate in
 * the separately qualified physical 327-page boot chain. Every selected
 * route fails closed on acquisition/check/dispatcher/release failure.
 * An uncertain held lease is retained on failure, never implicitly unlocked.
 */
.global directory_route_handler
directory_route_handler:
    leaq directory_route_config(%rip),%rdi
    leaq directory_route_state(%rip),%rsi
    movq directory_route_state+64(%rip),%rdx
    movl $1,%ecx
.global directory_lease_acquire_call
directory_lease_acquire_call:
    call {LEASE}
    testq %rax,%rax
    jne fatal_status
    movq directory_route_state+64(%rip),%rax
    movq %rax,directory_route_token(%rip)

    leaq directory_route_config(%rip),%rdi
    leaq directory_route_state(%rip),%rsi
    movq directory_route_token(%rip),%rdx
    movl $2,%ecx
.global directory_lease_precheck_call
directory_lease_precheck_call:
    call {LEASE}
    testq %rax,%rax
    jne fatal_status

    movq captured_frame(%rip),%rsi
    leaq directory_route_raw(%rip),%rdi
    movl $20,%ecx
    rep movsq
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq system_context(%rip),%rdx
    movl $123040,%ecx
    movl $0x620000,%r8d
    movl $1336192,%r9d
.global directory_dispatch_call
directory_dispatch_call:
    call {DISPATCH}
    testq %rax,%rax
    jne fatal_status

    leaq directory_route_config(%rip),%rdi
    leaq directory_route_state(%rip),%rsi
    movq directory_route_token(%rip),%rdx
    movl $2,%ecx
.global directory_lease_postcheck_call
directory_lease_postcheck_call:
    call {LEASE}
    testq %rax,%rax
    jne fatal_status
    leaq directory_route_config(%rip),%rdi
    leaq directory_route_state(%rip),%rsi
    movq directory_route_token(%rip),%rdx
    movl $3,%ecx
.global directory_lease_release_call
directory_lease_release_call:
    call {LEASE}
    testq %rax,%rax
    jne fatal_status
    movq $0,directory_route_token(%rip)

    leaq directory_route_raw(%rip),%rsi
    movq captured_frame(%rip),%rdi
    movl $20,%ecx
    rep movsq
    xorl %eax,%eax
    /* Reuse the exact old callback dispatch/finish publication protocol,
     * not the old usercopy bridge which would execute a second syscall. */
    jmp callback_dispatch_arguments_site
''')
    text=once(text,'system_context_end:\n.if anon_context_end', '''system_context_end:
.global directory_route_raw
directory_route_raw: .fill 160,1,0
directory_route_context_end:
.if directory_route_raw-system_context != 122880
.error "directory raw sibling must immediately follow the unchanged system root"
.endif
.if directory_route_context_end-system_context != 123040
.error "directory dispatch context must be exactly 123040 bytes"
.endif
.if anon_context_end''')
    text=once(text,'.section .note.GNU-stack,"",@progbits\n','''/* The dedicated candidate has no route-enable writer. Future protected
 * boot adoption must initialize the actual canonical physical lease first. */
.balign 64
.global directory_route_config,directory_route_state,directory_route_enable
directory_route_config: .skip 128
directory_route_state: .skip 256
directory_route_enable: .skip 8
directory_route_token: .skip 8
.section .note.GNU-stack,"",@progbits
''')
    return text.encode()

def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
    raw=derive(BASE.read_bytes())
    if a.check:assert TARGET.read_bytes()==raw
    else:TARGET.write_bytes(raw)

if __name__=='__main__':main()
