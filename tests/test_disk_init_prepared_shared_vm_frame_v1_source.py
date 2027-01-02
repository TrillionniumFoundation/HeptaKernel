#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the prepared frame wrapper with explicit service fixtures only."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared VM frame source checks require assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_prepared_shared_vm_frame_v1 as author
import test_disk_init_prepared_anon_start_v1_source as loans
import test_disk_init_brk_boot_prepare_v1 as model
import test_x86_vfs_syscall_frame as frame

MAX=(1<<64)-1
VM_MARKERS={author.ANON:b'ANONTEST',author.BRK:b'BRKTEST!'}
def words(*values):return struct.pack('<'+'Q'*len(values),*(value&MAX for value in values))
def word(raw,at):return int.from_bytes(raw[at:at+8],'little')
def replace(raw,at,value):return raw[:at]+words(value)+raw[at+8:]

def fixture(nr=12):
    raw=frame.changed(frame.frame(29),'rax',nr)
    for name,value in zip(('rdi','rsi','rdx','r10','r8','r9'),(0x40008123,0x2222222233333333,
        0x4444444455555555,0x6666666677777777,0x8888888899999999,0xaaaaaaaabbbbbbbb),strict=True):
        raw=frame.changed(raw,name,value)
    context=bytearray((index*31+17)&255 for index in range(81920))
    context[79280:79312]=bytes(32)
    return raw,bytes((index*19+29)&255 for index in range(4096)),bytes(context)

class Machine(loans.Machine):
    def __init__(self,source,roots,status=0,legacy_status=17):
        model.SourceModel.__init__(self,source)
        self.raw,self.user,self.system=roots
        self.spans={};self.events=[];self.vm_calls=0;self.legacy_calls=0
        self.status,self.legacy_status=status,legacy_status

    def run(self,name,args):
        if name in (author.ANON,author.BRK):
            nr=word(self.raw,112)&0xffffffff
            assert name==(author.BRK if nr==12 else author.ANON) and nr in (9,10,11,12)
            expected=[(40960,12288,True),(53312,12288,True),(0,40960,False)]
            for view,wanted in zip(args,expected,strict=True):
                assert view.obj is self.system and self.spans[id(view)]==wanted
                assert len(view)==wanted[1] and view.readonly==wanted[2]
            assert len(self.loans)==3
            registers=dict(zip(frame.RAW,struct.unpack('<20Q',self.raw),strict=True))
            request=words(0,nr,*(registers[key] for key in ('rdi','rsi','rdx','r10','r8','r9')))
            assert bytes(args[2][384:448])==request
            assert bytes(self.system[79264:79280])==bytes(16)
            args[2][752:760]=VM_MARKERS[name]
            self.vm_calls+=1;self.events.append(dict(kind='VM-fixture',name=name,request=request.hex(),result=self.status))
            return self.status
        if name=='native_vfs_frame_bridge':
            assert args[0] is self.raw and args[1] is self.user and args[2].obj is self.system
            assert self.spans[id(args[2])]==(65600,13712,False) and len(self.loans)==1
            assert word(self.raw,112)&0xffffffff not in (9,10,11,12)
            self.raw[112:120]=words(0xabcdef0123456789);self.user[0]=0x6b;args[2][0]=0xa7
            self.legacy_calls+=1;self.events.append(dict(kind='VFS-fixture',result=self.legacy_status))
            return self.legacy_status
        return model.SourceModel.run(self,name,args)

def prediction(case):
    raw,user,context=case['before']
    if tuple(map(len,(raw,user,context)))!=(160,4096,81920):return 1,case['before'],0,0
    nr=word(raw,112)&0xffffffff
    if nr not in (9,10,11,12):
        raw=replace(raw,112,0xabcdef0123456789);user=bytes([0x6b])+user[1:]
        context=context[:65600]+bytes([0xa7])+context[65601:]
        return case['legacy_status'],(raw,user,context),0,1
    if any(context[79280:79312]):return 17,case['before'],0,0
    state=bytearray(context);state[79264:79280]=bytes(16)
    status,saved,unchanged=frame.model(bytes(16),bytes(state[79136:79264]),raw)
    assert unchanged==raw
    if status:return status,(raw,user,bytes(state)),0,0
    state[79136:79264]=saved
    registers=dict(zip(frame.RAW,struct.unpack('<20Q',raw),strict=True))
    state[384:448]=words(0,nr,*(registers[key] for key in ('rdi','rsi','rdx','r10','r8','r9')))
    state[752:760]=VM_MARKERS[author.BRK if nr==12 else author.ANON]
    state[79264:79280]=words(1,case['vm_status'])
    return 0,(replace(raw,112,case['vm_status']),user,bytes(state)),1,0

def cases():
    rows=[]
    def add(name,before,status=0,legacy=17):
        rows.append(dict(id=name,before=before,vm_status=status,legacy_status=legacy))
    for nr in (9,10,11,12):
        for status in (0,1<<32,1<<63,MAX):add(f'number-{nr}-status-{status}',fixture(nr),status)
    for number in (9,10,11,12):
        for upper in (1<<32,1<<63):
            nr=upper|number;add(f'number-low32-{nr}',fixture(nr),MAX-4)
    for nr in (0,1,8,13,39,0xffffffff):add(f'fallback-{nr}',fixture(nr),legacy=(0xffffffff if nr==13 else 17))
    base=fixture()
    for role,size in enumerate((160,4096,81920)):
        for delta in (-1,1):
            roots=list(base);roots[role]=(roots[role]+b'\x91')[:size+delta]
            add(f'shape-{role}-{delta}',tuple(roots))
    for at in (79280,79288,79296,79304):
        add(f'stopped-{at}',(base[0],base[1],replace(base[2],at,1<<63)))
    malformed=(('cs',0x18),('ss',0x10),('rip',0),('rsp',0),('flags',2),
        ('flags',0x80000202),('rcx',0),('r11',0))
    for nr in (9,12):
        for index,(key,value) in enumerate(malformed):
            raw,user,state=fixture(nr);add(f'bad-frame-{nr}-{index}',(frame.changed(raw,key,value),user,state))
    assert len({row['id'] for row in rows})==len(rows)
    return rows

def observe(source,case):
    roots=[bytearray(raw) for raw in case['before']]
    machine=Machine(source,roots,case['vm_status'],case['legacy_status'])
    status=machine.run(author.PUBLIC,roots)
    assert (status,tuple(map(bytes,roots)),machine.vm_calls,machine.legacy_calls)==prediction(case),case['id']
    assert not machine.loans and not machine.spans
    return dict(id=case['id'],status=status,VM_fixture_calls=machine.vm_calls,VFS_fixture_calls=machine.legacy_calls,
        source_steps=machine.steps,events=machine.events,complete_before_sha256=[author.sha(raw) for raw in case['before']],
        complete_after_sha256=[author.sha(bytes(raw)) for raw in roots])

def retained_sequence(source):
    roots=[bytearray(raw) for raw in fixture()]
    root_ids=tuple(map(id,roots));machine=Machine(source,roots);observations=[]
    sequence=((12,MAX-4),(9,1<<32),(10,1<<63),(11,MAX),(13,0),(12,0),(9,MAX-11))
    for index,(nr,result) in enumerate(sequence):
        raw=fixture(nr)[0]
        for argument,name in enumerate(('rdi','rsi','rdx','r10','r8','r9')):
            raw=frame.changed(raw,name,((index+1)<<32)|(argument+1))
        # Model a new captured syscall without replacing any backing root.
        # User and system retain every byte from the preceding actual result.
        roots[0][:]=raw;machine.status=result
        before=tuple(map(bytes,roots));case=dict(before=before,vm_status=result,
            legacy_status=machine.legacy_status)
        previous_vm,previous_vfs,previous_steps=machine.vm_calls,machine.legacy_calls,machine.steps
        previous_events=len(machine.events)
        status=machine.run(author.PUBLIC,roots)
        actual=(status,tuple(map(bytes,roots)),machine.vm_calls-previous_vm,machine.legacy_calls-previous_vfs)
        assert actual==prediction(case),('retained',index,nr)
        assert tuple(map(id,roots))==root_ids and not machine.loans and not machine.spans
        observations.append(dict(index=index,syscall_number=nr,VM_fixture_result=result,status=status,
            VM_fixture_calls=actual[2],VFS_fixture_calls=actual[3],
            source_steps=machine.steps-previous_steps,events=machine.events[previous_events:],
            caller_replaced_raw_frame=True,complete_before_sha256=[author.sha(raw) for raw in before],
            complete_after_sha256=[author.sha(bytes(raw)) for raw in roots]))
    return dict(id='brk-anonymous-fallback-retained-roots',calls=len(observations),same_backing_roots=True,
        VM_fixture_calls=machine.vm_calls,VFS_fixture_calls=machine.legacy_calls,source_steps=machine.steps,
        observations=observations)

def check():
    for path,raw in author.generated().items():assert (ROOT/path).read_bytes()==raw
    source=(ROOT/author.SOURCE).read_text();rows=cases();by_id={row['id']:row for row in rows}
    observations=[observe(source,case) for case in rows]
    label='number-12-status-4294967296'
    target='{"function":"'+author.BRK+'"}'
    edits={
        'missing-brk-route':('prepared_frame_any_vm:bool = bool.or(', 'prepared_frame_any_vm:bool = bool.and('),
        'wrong-brk-target':(target,'{"function":"'+author.ANON+'"}'),
        'wrong-request-selector':('prepared_frame_number_at:usize = const() {"value":392}',
            'prepared_frame_number_at:usize = const() {"value":400}'),
        'wrong-claim-origin':('prepared_brk_claim_at:usize = const() {"value":53312}',
            'prepared_brk_claim_at:usize = const() {"value":53320}'),
        'unended-brk-context':('  _ = loan.end(prepared_brk_context)\n',''),
        'truncate-brk-result':('  prepared_brk_result:u64 = call(prepared_brk_pool,prepared_brk_claim,prepared_brk_context) '+target,
            '  prepared_brk_wide:u64 = call(prepared_brk_pool,prepared_brk_claim,prepared_brk_context) '+target+'\n'
            '  prepared_brk_low:u32 = int.cast(prepared_brk_wide) {"mode":"wrap"}\n'
            '  prepared_brk_result:u64 = int.cast(prepared_brk_low) {"mode":"wrap"}'),
    }
    controls=[]
    for name,(old,new) in edits.items():
        assert source.count(old)==1,name
        try:observe(source.replace(old,new),by_id[label])
        except AssertionError:controls.append(name)
        else:raise AssertionError(('undetected source fault',name))
    return dict(schema='heptakernel.prepared-shared-vm-frame-source.v1',status='SOURCE_MODEL_PASS',
        source_sha256=author.sha(source.encode()),author_sha256=author.sha(Path(author.__file__).read_bytes()),
        test_sha256=author.sha(Path(__file__).read_bytes()),cases=observations,
        retained_sequence=retained_sequence(source),source_controls_detected=controls,
        VM_and_VFS_are_explicit_fixtures=True,real_prepared_coordinator_source_executions=0,
        actual_native_compilations=0,actual_privileged_executions=0,guest_executions=0)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();assert not args.output.exists();result=check()
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status=result['status'],cases=len(result['cases']),
        retained_calls=result['retained_sequence']['calls'],source_controls_detected=len(result['source_controls_detected']),
        actual_native_compilations=0,actual_privileged_executions=0)))

if __name__=='__main__':main()
