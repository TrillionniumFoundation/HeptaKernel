#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive an independent production cold paging-config caller by three reversible edits."""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Paging configuration derivation requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_disk_init_anon_config_boot_v1 as previous
import author_disk_init_paging_config_v1 as config
ORIGINAL=ROOT/"arch/x86_64/disk_init_anon_config_boot_v1.S"
TARGET=ROOT/"arch/x86_64/disk_init_paging_config_boot_v1.S"
ORIGINAL_SHA256="ff3d48293a29a3f289bd8723ebf5ca1527fd82684a0da4d816467a895427ed94"
OLD_HEADER="paging_request: .quad 3,__kernel_start,__kernel_end,pml4,0,0,0,user_first\n"
NEW_HEADER="paging_request: .fill 64,1,0\n"
CALL_BLOCK='''    /* Native HIA publishes the cold paging header before its first read.
     * The adjacent native user-memory claim remains outside this view. */
paging_config_arguments_site:
    leaq paging_request(%rip),%rdi
    movl $64,%esi
    leaq runtime_state+16(%rip),%rdx
    movl $8,%ecx
    leaq paging_config_request(%rip),%r8
    movl $40,%r9d
paging_config_call_site:
    call native_disk_init_paging_config
paging_config_call_return:
    testq %rax,%rax
    jne fatal_status
paging_config_guard_return:
'''
REQUEST_BLOCK='''.balign 8
paging_config_request:
    .quad paging_request,pml4,user_first,__kernel_end,1
paging_config_request_end:
.if paging_config_request_end-paging_config_request != 40
.error "cold paging configuration geometry must remain 40 bytes"
.endif

'''
ORDER_INPUTS={
    "src/disk_init_memory_admit.hepta":"89797b21ce0e72e9d99d1c2bb0a513174a6914b76fc331194c94da0ab8db8de8",
    "src/disk_init_memory_start.hepta":"a98695c3c5db712cdf4149cd5f3423b5d737c8897ce4e7c2b36cf7a2ee3447a6",
    "src/disk_init_paging_start.hepta":"9544bc17b13c5275c9c7c47010b2729d1ce0e44e7aa95d0576750332f9bf923c",
    "src/disk_init_user_paging.hepta":"22efab6661f476b02b8b217e8c2de32f528c8ad42cf5844b7531b8d5b8097a9a",
}

def source():
    previous.check(ORIGINAL)
    raw=ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA256
    text=raw.decode()
    for name,digest in ORDER_INPUTS.items():
        assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest,name
    anchor="memory_start_guard_return:\n"
    data='.section .data,"aw",@progbits\n'
    assert text.count(OLD_HEADER)==text.count(anchor)==text.count(data)==1
    assert text.count("    call ")==26
    assert text.index("    PHASE 2\n")<text.index("memory_start_call_site:")<text.index(anchor)<text.index("paging_arguments_site:")
    assert "    PHASE " not in text[text.index(anchor):text.index("paging_arguments_site:")]
    result=text.replace(OLD_HEADER,NEW_HEADER).replace(anchor,anchor+CALL_BLOCK).replace(data,REQUEST_BLOCK+data)
    assert result.count("    call ")==27
    assert result.count("    call native_disk_init_paging_config\n")==1
    assert result.count(NEW_HEADER)==result.count(CALL_BLOCK)==result.count(REQUEST_BLOCK)==1
    assert result.replace(NEW_HEADER,OLD_HEADER).replace(CALL_BLOCK,"").replace(REQUEST_BLOCK,"")==text
    body=config.SOURCE.read_bytes()
    assert body==config.module()
    assert config.ABI.read_bytes()==(json.dumps(config.contract(body),sort_keys=True,indent=2)+"\n").encode()
    return result.encode()


def check(path=TARGET):
    expected=source()
    assert Path(path).read_bytes()==expected
    return dict(schema="heptakernel.disk-init-paging-config-boot-derivation.v1",status="SOURCE_DERIVATION_PASS",
        original=str(ORIGINAL),candidate=str(Path(path).resolve()),original_sha256=ORIGINAL_SHA256,
        derived_sha256=hashlib.sha256(expected).hexdigest(),derived_bytes=len(expected),
        exact_reversible_source_edits=3,original_assembly_calls=26,derived_assembly_calls=27,
        static_header_bytes_removed=64,initial_header_zero_bytes=64,new_readonly_request_bytes=40,
        root_bytes=[64,8,40],machine_argument_words=6,phase_pointer="runtime_state+16",required_phase=2,
        state_pointer="paging_request",request_pointer="paging_config_request",
        request_words=["paging_request","pml4","user_first","__kernel_end",1],
        first_consumer="native_disk_init_paging_start -> native_disk_init_user_paging",
        order_source_sha256=ORDER_INPUTS,
        memory_admit_startup_read=[0,32],memory_admit_work=[167856,184240],
        header_in_startup=[57264,57328],first_paging_borrow_in_startup=[57264,57584],
        header_in_memory_start_root=[49152,49216],
        memory_start_borrows=[[0,4096],[36864,49152],[49216,61504]],
        only_hia_write_interval=[0,64],full64_refusal_guard=True,
        original_claim_bytes_and_provider_arguments_preserved=True,
        final_elf_address_call_order_and_stack_binding_required=True,
        original_boot_unchanged=hashlib.sha256(ORIGINAL.read_bytes()).hexdigest()==ORIGINAL_SHA256,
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
        assert not args.output.exists(),"fresh candidate source required"
        args.output.write_bytes(source())
        print(json.dumps(check(args.output),sort_keys=True))


if __name__=="__main__":
    main()
