#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a production anonymous-config caller without changing the selected boot."""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Production caller derivation requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_disk_init_callback_dispatch_boot as previous
import author_disk_init_anon_config_v1 as config
ORIGINAL=ROOT/"arch/x86_64/disk_init_callback_dispatch_boot.S"
TARGET=ROOT/"arch/x86_64/disk_init_anon_config_boot_v1.S"
ORIGINAL_SHA256="06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8"
OLD_HEADER='''    .ascii "HKVMC001"
    .quad 1,__kernel_start,__kernel_end,pml4,pdpt,kernel_pd,user_pd
    .quad anon_context,40960,anon_pt_a,anon_pt_b,0x40200000,64,0xc01000,0x4000000
    .quad pmm_work,12288,user_memory_work,12288,4096,544,4096
    .fill 9,8,0
'''
NEW_HEADER='''    /* The production HIA configuration owner publishes these 32 words. */
    .fill 32,8,0
'''
CALL_BLOCK='''    /* Use the existing phase slot after loader-alias retirement succeeds.
     * HIA validates the original production layout before any header write. */
anon_config_arguments_site:
    leaq system_context(%rip),%rdi
    movl $65600,%esi
    leaq runtime_state+16(%rip),%rdx
    movl $8,%ecx
    leaq anon_config_request(%rip),%r8
    movl $32,%r9d
anon_config_call_site:
    call native_disk_init_anon_config
anon_config_call_return:
    testq %rax,%rax
    jne fatal_status
anon_config_guard_return:
'''
REQUEST_BLOCK='''.balign 8
anon_config_request:
    .quad system_context,pml4,__kernel_end,1
anon_config_request_end:
.if anon_config_request_end-anon_config_request != 32
.error "production anonymous configuration request must remain 32 bytes"
.endif

'''


def source():
    previous.check(ORIGINAL)
    raw=ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA256
    text=raw.decode("utf-8")
    anchor="loader_alias_retire_guard_return:\n"
    data='.section .data,"aw",@progbits\n'
    assert text.count(OLD_HEADER)==text.count(anchor)==text.count(data)==1
    assert text.count("    call ")==25
    result=text.replace(OLD_HEADER,NEW_HEADER).replace(anchor,anchor+CALL_BLOCK).replace(data,REQUEST_BLOCK+data)
    assert result.count("    call ")==26
    assert result.count("    call native_disk_init_anon_config\n")==1
    assert result.count("    call native_disk_init_anon_start\n")==1
    assert '    .ascii "HKVMC001"\n' not in result
    assert result.count(NEW_HEADER)==result.count(CALL_BLOCK)==result.count(REQUEST_BLOCK)==1
    inverse=result.replace(NEW_HEADER,OLD_HEADER).replace(CALL_BLOCK,"").replace(REQUEST_BLOCK,"")
    assert inverse==text,"only the declared three edits may change the original bootstrap"
    body=config.SOURCE.read_bytes()
    assert body==config.module()
    assert config.ABI.read_bytes()==(json.dumps(config.contract(body),sort_keys=True,indent=2)+"\n").encode()
    return result.encode("utf-8")


def check(path=TARGET):
    expected=source()
    assert Path(path).read_bytes()==expected
    return dict(schema="heptakernel.disk-init-anon-config-boot-derivation.v1",
        status="SOURCE_DERIVATION_PASS",original=str(ORIGINAL),candidate=str(Path(path).resolve()),
        original_sha256=ORIGINAL_SHA256,derived_sha256=hashlib.sha256(expected).hexdigest(),
        derived_bytes=len(expected),original_assembly_calls=25,derived_assembly_calls=26,
        exact_reversible_source_edits=3,static_header_bytes_removed=256,
        initial_header_zero_bytes=256,new_readonly_request_bytes=32,
        root_bytes=[65600,8,32],machine_argument_words=6,
        phase_pointer="runtime_state+16",phase_value_required=8,
        state_pointer="system_context",request_pointer="anon_config_request",
        request_words=["system_context","pml4","__kernel_end",1],
        only_hia_write_interval=[0,256],full64_refusal_guard=True,
        prior_loader_alias_success_guard_preserved=True,
        next_anon_start_call_and_arguments_preserved=True,
        original_provider_and_existing_root_storage_preserved=True,
        original_boot_not_modified=hashlib.sha256(ORIGINAL.read_bytes()).hexdigest()==ORIGINAL_SHA256,
        final_elf_address_and_call_binding_required=True,
        default_runtime_installed=False,native_runtime_integration_qualified=False,
        guest_executions=0,full_linux_acceptance="HOLD")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check",nargs="?",const=TARGET,type=Path)
    mode.add_argument("--output",type=Path)
    args=parser.parse_args()
    if args.check is not None:
        print(json.dumps(check(args.check),sort_keys=True))
    else:
        assert not args.output.exists(),"candidate source must use a fresh path"
        args.output.write_bytes(source())
        print(json.dumps(check(args.output),sort_keys=True))


if __name__=="__main__":
    main()
