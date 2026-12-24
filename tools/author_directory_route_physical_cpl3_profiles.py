#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the exact default-off route's selected arm with actual 327 adoption.

Only the independent diagnostic image is generated. Legacy sentinel exits are
not asserted to execute the default VFS bridge or qualify default adoption.
"""
from pathlib import Path
import hashlib
ROOT=Path(__file__).resolve().parents[1]
PHYSICAL=ROOT/'tests/fixtures/directory_workspace327_owner_v2_adoption.S'
DEFAULT=ROOT/'arch/x86_64/disk_init_callback_dispatch_directory_v1_boot.S'
ROUTE=ROOT/'tests/fixtures/directory_route_physical_cpl3_profiles.inc'
OUTPUT=ROOT/'tests/fixtures/directory_route_physical_cpl3_profiles.S'
def once(source,old,new):
    assert source.count(old)==1,old
    return source.replace(old,new)
def generate():
    physical=PHYSICAL.read_text();default=DEFAULT.read_text()
    # Preserve complete actual adoption, change only diagnostic entry and the
    # authorized pre-retirement user loader operation (not a synthetic root).
    physical=once(physical,' call directory327_diagnostic_main\n',' call directory327_route_main\n')
    physical=once(physical,' ZEROFRAMES CONTEXT1+40960\n',' ZEROFRAMES CONTEXT1+40960\n call directory_route_load_user\n testq %rax,%rax\n jne .Lprepare_exit\n')
    physical=once(physical,' /* Actual original table entries for 64..72MiB, in both roots. */\n',''' .ifdef DIRECTORY_ROUTE_DOMAIN
 THREE PCFG0,64,ROOT0,24704,CONTEXT0,122880
 HCALL 66,native_default_task_domain_vm_state_init
 testq %rax,%rax
 jne .Lprepare_exit
 THREE PCFG1,64,ROOT1,24704,CONTEXT1,122880
 HCALL 67,native_default_task_domain_vm_state_init
 testq %rax,%rax
 jne .Lprepare_exit
 TWO PCFG0,64,CONTEXT0,65600
 HCALL 68,native_default_task_domain_usercopy_bind_v1
 testq %rax,%rax
 jne .Lprepare_exit
 TWO PCFG1,64,CONTEXT1,65600
 HCALL 69,native_default_task_domain_usercopy_bind_v1
 testq %rax,%rax
 jne .Lprepare_exit
 .endif
 /* Actual original table entries for 64..72MiB, in both roots. */
''')
    start=default.index('syscall_callback:\n')
    skip=default.index('bridge_arguments_site:\n',start)
    finish=default.index('callback_dispatch_arguments_site:\n',skip)
    end=default.index('/* The sole process has terminated.',finish)
    selected=default[start:skip]+'''bridge_arguments_site:
    /* Explicit diagnostic terminal; no default legacy syscall executed. */
    movq captured_frame(%rip),%rax
    cmpl $0x7fff1234,112(%rax)
    jne fatal_status
    jmp directory_route_terminal
'''+default[finish:end]
    # Both original selected-route call body and callback finish are exact.
    assert selected.endswith(default[finish:end])
    return (physical+'\n'+ROUTE.read_text()+'\n.section .text.route,"ax"\n'+selected).encode()
if __name__=='__main__':
    import sys
    raw=generate()
    if '--check' in sys.argv:assert OUTPUT.read_bytes()==raw
    else:OUTPUT.write_bytes(raw)
