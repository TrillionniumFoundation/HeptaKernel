#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add actual IRQ observation/activation geometry to the retained TLS protocol."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_tls_taskpair_transfer_v2 as original
SOURCE=ROOT/'src/tls_taskpair_transfer_pit_v3.hepta'
ABI=ROOT/'compatibility/tls-taskpair-transfer-pit-v3-abi.json'
ORIGINAL_SHA256='fd6816bdf1fb225f4c2e7c01f529f5998ae8291bbde035f34519b42334e0574d'
IRQ_EXPORTS=('native_tls_taskpair_observe_irq_v3','native_tls_taskpair_activate_irq_v3')
EXPORTS=(*original.EXPORTS,*IRQ_EXPORTS)
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def functions(raw):
    rows=re.findall(rb'(?ms)^(fn ([A-Za-z0-9_]+)\(.*?^end\n)',raw)
    result={name.decode():body for body,name in rows}
    assert len(result)==len(rows)
    return result


def once(raw,before,after):
    assert raw.count(before)==1,(before,raw.count(before))
    return raw.replace(before,after,1)


def compose():
    before,spec=original.compose()
    assert before==original.SOURCE.read_bytes() and sha(before)==ORIGINAL_SHA256
    assert original.ABI.read_bytes()==(json.dumps(spec,indent=2,sort_keys=True)+'\n').encode()
    bodies=functions(before)
    helper=once(bodies['tp_hardware_valid'],b'fn tp_hardware_valid(',b'fn tp_irq_hardware_valid_v3(')
    edits=(
        (b'tls_v213:u64 = const() {"value":1}',b'tls_v213:u64 = const() {"value":2}'),
        (b'tls_v260:usize = const() {"value":216}',b'tls_v260:usize = const() {"value":224}'),
        (b'tls_v267:usize = const() {"value":216}',b'tls_v267:usize = const() {"value":224}'),
        (b'tls_v269:u64 = const() {"value":224}',b'tls_v269:u64 = const() {"value":168}'))
    for old,new in edits:helper=once(helper,old,new)
    extra=[helper]
    derivation=[]
    for old,new in zip((original.EXPORTS[1],original.EXPORTS[6]),IRQ_EXPORTS,strict=True):
        body=once(bodies[old],('fn '+old+'(').encode(),('fn '+new+'(').encode())
        body=once(body,b'"function":"tp_hardware_valid"',b'"function":"tp_irq_hardware_valid_v3"')
        extra.append(body)
        derivation.append(dict(original=old,derived=new,original_sha256=sha(bodies[old]),derived_sha256=sha(body)))
    old_line=('exports('+','.join(original.EXPORTS)+')').encode()
    source=once(before,old_line,('exports('+','.join(EXPORTS)+')').encode())+b''.join(extra)
    now=functions(source)
    assert all(now[name]==body for name,body in bodies.items())
    assert len(now)==len(bodies)+3
    result=dict(spec)
    result.update(schema='heptakernel.tls-taskpair-transfer-pit-v3-abi.v1',version=3,
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),exports=list(EXPORTS),
        retained_state_version=2,retained_config_version=2,
        preserved_original_source=str(original.SOURCE.relative_to(ROOT)),
        preserved_original_source_sha256=sha(before),
        preserved_function_bodies={name:sha(body) for name,body in bodies.items()},
        derived_functions=derivation,
        irq_witness=dict(bytes=128,version=2,cpu=0,
            raw_frame='config.irq_stack_top -160',direct_callback_entry_rsp='config.irq_stack_top -168',
            syscall_witness_version1_refused=True,actual_hardware_origin_required=True,
            layout_words=['version2',*spec['witness_words'][1:]]),
        irq_hardware_derivation=dict(original_sha256=sha(bodies['tp_hardware_valid']),
            derived_sha256=sha(helper),explicit_edits=[dict(before=a.decode(),after=b.decode()) for a,b in edits]),
        irq_sequence=['capture full original IRQ frame and advance authority serial without selecting',
            'observe_irq only when the other protected task is RUNNABLE',
            'ordinary PIT scheduler selects destination',
            'unchanged typed restore prepares and applies both TLS values',
            'guarded original CR3 switch installs destination',
            'activate_irq consumes actual destination witness with same captured serial',
            'selected-frame gate requires ACTIVE matching destination before native return'],
        same_task_rule='If no other task is RUNNABLE, skip transfer observe/restore, retain ACTIVE state, and return only through the existing authority selected-frame gate.',
        native_graph=dict(objects=1,abi_records=9,external_calls=0,object_capacity=24,abi_record_capacity=1024))
    result['scope']=dict(spec['scope'],irq_observation_entry_added=True,
        actual_interrupt_delivery_qualified=False,hardware_restore_qualified=False)
    return source,result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true');parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    if not __debug__:parser.error('Assertions required')
    source,spec=compose();abi=(json.dumps(spec,indent=2,sort_keys=True)+'\n').encode()
    if args.write:SOURCE.write_bytes(source);ABI.write_bytes(abi)
    else:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    print(json.dumps(dict(status='PASS',source_sha256=sha(source),
        preserved_functions=len(spec['preserved_function_bodies']),exports=len(EXPORTS))))


if __name__=='__main__':main()
