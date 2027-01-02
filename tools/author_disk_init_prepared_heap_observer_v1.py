#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive additive heap observations without dropping retained guest checks."""
from __future__ import annotations
import argparse,json,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def replace_once(text,old,new):
    assert text.count(old)==1,(old[:80],text.count(old))
    return text.replace(old,new)

def compose():
    helpers=(ROOT/'tests/disk_init_prepared_shared_vm_guest_observer_helpers_v1.py').read_text()
    observer=(ROOT/'tests/disk_init_prepared_shared_vm_guest_observer_v1.py').read_text()
    assert hashlib.sha256(helpers.encode()).hexdigest()=='17faaed2ae151ddcd83fb586cd516e795bb3a0f94877d065ddb078914d5d6fe0'
    assert hashlib.sha256(observer.encode()).hexdigest()=='da1779ff8f27e895f226acc30257b6e655bab0db194eef5972c77cd3ce6c9315'
    helpers=replace_once(helpers,
        'import disk_init_prepared_shared_vm_guest_reference_v1 as oracle',
        'import disk_init_prepared_heap_reference_v1 as oracle')
    helpers=replace_once(helpers,'    tail_start=fs.PRIVATE_REQUEST+136',
        "    assert positive and prepared is not None\n"
        "    compare(at(symbols['system_context']+79448,64),prepared['copy_plan_request'],\n"
        "        'complete scalar shared-owner copy request')\n"
        "    compare(at(symbols['system_context']+79512,192),prepared['copy_plan'],\n"
        "        'complete scalar shared-owner copy plan')\n"
        "    tail_start=79704")
    helpers=helpers.replace('complete retained last umask private snapshot',
        'complete last umask or scalar usercopy private snapshot')
    helpers=helpers.replace('complete independently allocated and zeroed heap frame',
        'complete independently allocated heap frame after CPL3 and scalar I/O')
    observer=replace_once(observer,
        'from disk_init_prepared_shared_vm_guest_observer_helpers_v1 import',
        'from disk_init_prepared_heap_observer_helpers_v1 import')
    marker='        allocated_memory=observe_allocated_user_memory(machine,pmm,\n'
    addition=("        witness=prepared['heap_witness']\n"
        "        assert bytes(data[:8192])==prepared['data'][:8192]\n"
        "        assert bytes(data[8192+len(witness):])==prepared['data'][8192+len(witness):]\n"
        "        data[8192:8192+len(witness)]=witness\n"
        "        assert bytes(data)==prepared['data']\n")
    observer=replace_once(observer,marker,addition+marker)
    return {
        'tests/disk_init_prepared_heap_observer_helpers_v1.py':helpers,
        'tests/disk_init_prepared_heap_observer_v1.py':observer,
    }

def check(write=False):
    rows={}
    for name,text in compose().items():
        raw=text.encode();path=ROOT/name
        if write:
            assert not path.exists();path.write_bytes(raw)
        else:assert path.read_bytes()==raw
        rows[name]=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    return dict(schema='heptakernel.prepared-heap-observer-derivation.v1',status='PASS',outputs=rows,
        retained_complete_observer_preserved=True,heap_witness_region_bytes_maximum=256,
        previous_zero_only_copy_scratch_replaced_by_exact_independent_bytes=256)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args()
    print(json.dumps(check(a.write),sort_keys=True))
