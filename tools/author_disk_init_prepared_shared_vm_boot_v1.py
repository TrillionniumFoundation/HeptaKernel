#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive an isolated shared-config/prepared-cold boot transport from runtime109."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared VM boot derivation requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
SOURCE=Path('arch/x86_64/disk_init_prepared_shared_vm_boot_v1.S')
ABI=Path('compatibility/disk-init-prepared-shared-vm-boot-v1.json')
BASE='arch/x86_64/disk_init_umask_runtime109_v1_boot.S'
COLD='native_disk_init_prepared_anon_start_v1'
CONFIG='native_disk_init_shared_config_v2'
PINS={
    BASE:'5a44d83942c1b6d884117bf695bf5af661a48845158c46344829ce694f1e4b4a',
    'src/disk_init_prepared_anon_start_v1.hepta':'802ff947afb7f84e6ab7286341a896ba7a8c4144a39c2d8056454fefd4cd8fdf',
    'src/disk_init_shared_config_v2.hepta':'5762a71514a3cc8f9939f0f2a0af3d504ea076103a3f237da44a6e32afc60681',
    'src/disk_init_exec_start.hepta':'6a3942781fcd66b487ce81dd87d5cc34442730c503ecc0f79ff56af6b01e5957',
    'src/disk_init_pages_start.hepta':'f3321b2672f7a9138caed72f316acca07eb1ed7a7065df2548f8731991cbd505',
}
OLD='''    /* The privileged HIA coordinator owns the wrapped count and full status;
     * the original initializer still receives its exact three borrowed views. */
anon_init_arguments_site:
    leaq system_context(%rip),%rdi
    movl $65600,%esi
    leaq anon_init_state(%rip),%rdx
    movl $16,%ecx
anon_init_call_site:
    call native_disk_init_anon_start
'''
NEW='''    /* The accepted ELF buffer and its admitted byte count are the same
     * owners already consumed by exec-start and pages-start. HIA performs
     * ordinary cold admission before borrowing any initializer owner view. */
anon_init_arguments_site:
    leaq elf_file(%rip),%rdi
    movq runtime_state+160(%rip),%rsi
    leaq system_context(%rip),%rdx
    movl $65600,%ecx
    leaq anon_init_state(%rip),%r8
    movl $16,%r9d
anon_init_call_site:
    call native_disk_init_prepared_anon_start_v1
'''
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def generated(root=ROOT):
    root=Path(root)
    for name,digest in PINS.items():assert sha((root/name).read_bytes())==digest,name
    raw=(root/BASE).read_bytes();text=raw.decode();edits=[]
    for old,new in (('    call native_disk_init_anon_config\n','    call '+CONFIG+'\n'),(OLD,NEW)):
        assert old!=new and text.count(old)==1 and new not in text
        text=text.replace(old,new);edits.append((old,new))
    inverse=text
    for old,new in reversed(edits):assert inverse.count(new)==1;inverse=inverse.replace(new,old)
    assert inverse.encode()==raw
    old_calls=re.findall(rb'^    call (\w+)\n',raw,re.M)
    new_calls=re.findall(rb'^    call (\w+)\n',text.encode(),re.M)
    wanted=[{b'native_disk_init_anon_config':CONFIG.encode(),b'native_disk_init_anon_start':COLD.encode()}.get(name,name) for name in old_calls]
    assert new_calls==wanted and len(new_calls)==len(old_calls)
    for label in ('anon_config','anon_init'):
        guard=label+'_call_return:\n    testq %rax,%rax\n    jne fatal_status\n'+label+'_guard_return:\n'
        assert text.count(guard)==1 and raw.count(guard.encode())==1
    declaration=dict(schema='heptakernel.prepared-shared-vm-boot-transport.v1',source=str(SOURCE),source_sha256=sha(text.encode()),
        original=BASE,original_sha256=sha(raw),exact_reversible_edits=2,complete_original_source_inverse=True,
        original_direct_calls=len(old_calls),prepared_direct_calls=len(new_calls),
        configuration=dict(entry=CONFIG,parameters=['system_context',65600,'runtime_state+16',8,'anon_config_request',32],
            request_words=['system_context','pml4','__kernel_end',1],full_u64_success_guard=True),
        cold=dict(entry=COLD,parameters=['elf_file','load64(runtime_state+160)','system_context',65600,'anon_init_state',16],
            machine_argument_words=6,ELF_root='original exec-start/page-loader storage',
            ELF_length_field='original admitted file-size word',full_u64_success_guard=True),
        ordering=['loader-alias-retirement success','shared configuration success','prepared cold caller success','original stack initialization'],
        unchanged_storage=True,unchanged_other_calls=True,unchanged_default_selection=True,pinned=PINS,
        scope=dict(final_ELF_argument_binding_required=True,complete_runtime_gate_required=True,
            prepared_frame_and_shared_usercopy_must_be_composed=True,guest_executions=0,default_runtime_adopted=False,
            full_linux_acceptance='HOLD'))
    return {SOURCE:text.encode(),ABI:(json.dumps(declaration,indent=2,sort_keys=True)+'\n').encode()}

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true')
    parser.add_argument('--check',action='store_true');args=parser.parse_args();outputs=generated()
    for name,raw in outputs.items():
        if args.write:(ROOT/name).write_bytes(raw)
        else:assert (ROOT/name).read_bytes()==raw,name
    print(json.dumps(dict(status='SOURCE_DERIVATION_PASS',source_bytes=len(outputs[SOURCE]),source_sha256=sha(outputs[SOURCE]),
        exact_reversible_edits=2,default_runtime_adopted=False)))

if __name__=='__main__':main()
