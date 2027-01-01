#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-order and root-custody checks for the prepared cold caller."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared cold caller source checks require assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_prepared_anon_start_v1 as author
import test_disk_init_brk_boot_prepare_v1 as boot

MAX=(1<<64)-1
sha=lambda value:hashlib.sha256(value).hexdigest()

class Machine(boot.SourceModel):
    def __init__(self,source,roots,*,terminal_status=0,prepare_status=None):
        ordinary=(ROOT/'src/disk_init_brk_boot_prepare_v1.hepta').read_text()
        super().__init__(source+'\n'+ordinary)
        self.image,self.system,self.observation=roots
        self.terminal_status=terminal_status;self.prepare_override=prepare_status
        self.prepare_calls=0;self.terminal_calls=0;self.prepare_result=None
        self.spans={};self.events=[]

    def run(self,name,args):
        if name==author.PREPARE:
            assert args[0] is self.image and args[1] is self.system
            assert not self.loans
            self.prepare_calls+=1;self.events.append('ordinary-prepare')
            status=super().run(name,args) if self.prepare_override is None else self.prepare_override
            self.prepare_result=status
            assert not self.loans
            return status
        if name==author.TERMINAL:
            assert self.prepare_result==0 and self.prepare_calls==1
            assert len(args)==3
            expected=[(40960,12288,True),(53312,12288,True),(0,40960,False)]
            for view,wanted in zip(args,expected,strict=True):
                assert view.obj is self.system and self.spans[id(view)]==wanted
                assert len(view)==wanted[1] and view.readonly==wanted[2]
                assert bytes(view)==bytes(self.system[wanted[0]:wanted[0]+wanted[1]])
            assert len(self.loans)==3
            assert int.from_bytes(args[2][1168:1176],'little')==0x40000000
            assert int.from_bytes(args[2][1192:1200],'little')==0x40008000
            assert int.from_bytes(args[2][1200:1208],'little')==0x40048000
            assert args[2][1280:1288]==b'HIAMMP01'
            self.events.append('prepared-initializer-fixture');self.terminal_calls+=1
            # An explicit fixture mutation proves these are views of the same
            # system allocation; it is not an execution of the real initializer.
            args[2][752:760]=b'INITTEST'
            return self.terminal_status
        return super().run(name,args)

    def operation(self,op,args,attr,typ):
        if op in ('borrow.read','borrow.read_range','borrow.mut_range'):
            parent=args[0]
            begin,size=(0,len(parent)) if op=='borrow.read' else tuple(args[1:])
            readonly=op!='borrow.mut_range'
            assert 0<=begin<=begin+size<=len(parent)
            for view,owner in self.loans:
                if owner is parent:
                    old_at,old_size,old_readonly=self.spans[id(view)]
                    assert (readonly and old_readonly) or begin+size<=old_at or old_at+old_size<=begin
            view=memoryview(parent)[begin:begin+size]
            if readonly:view=view.toreadonly()
            self.loans.append((view,parent));self.spans[id(view)]=(begin,size,readonly)
            return view
        if op=='loan.end':
            assert id(args[0]) in self.spans
            del self.spans[id(args[0])]
            return super().operation(op,args,attr,typ)
        return super().operation(op,args,attr,typ)

def fixture():
    image,system=boot.fixture()
    return image,system,struct.pack('<2Q',7,0x1122334455667788)

def cases():
    base=fixture();rows=[]
    def add(name,roots=base,terminal=0,prepare=None):
        rows.append(dict(id=name,before=roots,terminal_status=terminal,prepare_status=prepare))
    add('prepared-success')
    for status in (1<<32,1<<63,MAX-4):add(f'initializer-status-{status}',terminal=status)
    for status in (1,1<<32,1<<63,MAX):add(f'preparation-private-status-{status}',prepare=status)
    image=bytearray(base[0]);image[0]=0
    add('invalid-ELF-before-initializer',(bytes(image),base[1],base[2]))
    for at in (255,1280,40959):
        system=bytearray(base[1]);system[at]^=1
        add(f'admission-byte-{at}',(base[0],bytes(system),base[2]))
    for role,size in ((0,175),(1,65599),(2,15)):
        roots=list(base);roots[role]=roots[role][:size]
        add(f'root-shape-{role}',tuple(roots))
    add('counter-wrap',(base[0],base[1],struct.pack('<2Q',MAX,MAX)))
    status,prepared=boot.expected(base[:2],tuple(map(len,base[:2])));assert status==0
    add('already-prepared',(*prepared,base[2]))
    return rows

def wanted(row):
    image,system,observation=row['before']
    if not (176<=len(image)<=65536 and len(system)==65600 and len(observation)==16):
        return boot.EINVAL,row['before'],0,0
    if row['prepare_status'] is None:
        status,(after_image,after_system)=boot.expected((image,system),(len(image),len(system)))
    else:status=row['prepare_status'];after_image,after_system=image,system
    terminal_calls=0
    if status==0:
        state=bytearray(after_system);state[752:760]=b'INITTEST';after_system=bytes(state)
        status=row['terminal_status'];terminal_calls=1
    count=(int.from_bytes(observation[:8],'little')+1)&MAX
    return status,(after_image,after_system,struct.pack('<2Q',count,status)),1,terminal_calls

def observe(source,row):
    roots=[bytearray(value) for value in row['before']]
    machine=Machine(source,roots,terminal_status=row['terminal_status'],prepare_status=row['prepare_status'])
    status=machine.run(author.EXPORT,roots)
    actual=(status,tuple(bytes(value) for value in roots),machine.prepare_calls,machine.terminal_calls)
    assert actual==wanted(row),row['id']
    assert not machine.loans and not machine.spans
    assert bytes(roots[0])==row['before'][0]
    return dict(id=row['id'],status=status,ordinary_prepare_source_calls=machine.prepare_calls,
        policy_provider_model_calls=machine.calls,initializer_fixture_calls=machine.terminal_calls,
        source_steps=machine.steps,events=machine.events,
        complete_before_sha256=[sha(value) for value in row['before']],
        complete_after_sha256=[sha(bytes(value)) for value in roots])

def check():
    for path,raw in author.generated().items():assert (ROOT/path).read_bytes()==raw,path
    source=(ROOT/author.SOURCE).read_text();rows=cases();by_id={row['id']:row for row in rows}
    results=[observe(source,row) for row in rows]
    edits={
        'ignore-preparation-refusal':('prepared:bool = compare.eq(prepare_status,zero)',
                                      'prepared:bool = compare.eq(zero,zero)','invalid-ELF-before-initializer'),
        'misbound-pool':('pool_at:usize = const() {"value":40960}',
                        'pool_at:usize = const() {"value":40961}','prepared-success'),
        'aliased-claim':('claim_at:usize = const() {"value":53312}',
                        'claim_at:usize = const() {"value":40960}','prepared-success'),
        'unended-context-loan':('  _ = loan.end(context)\n','','prepared-success'),
        'truncate-private-result':('  ret(finished_status)',
            '  truncated:u32 = int.cast(finished_status) {"mode":"wrap"}\n  widened:u64 = int.cast(truncated) {"mode":"wrap"}\n  ret(widened)',
            'preparation-private-status-4294967296'),
    }
    controls=[]
    for name,(old,new,case) in edits.items():
        assert source.count(old)==1
        try:observe(source.replace(old,new),by_id[case])
        except AssertionError:controls.append(name)
        else:raise AssertionError(('undetected source control',name))
    return dict(schema='heptakernel.prepared-anon-start-source.v1',status='SOURCE_MODEL_PASS',
        source_sha256=sha(source.encode()),author_sha256=sha((ROOT/'tools/author_disk_init_prepared_anon_start_v1.py').read_bytes()),
        test_sha256=sha(Path(__file__).read_bytes()),cases=results,source_controls_detected=controls,
        actual_subject_compilations=0,actual_privileged_terminal_calls=0,guest_executions=0,
        source_model_only=True,initializer_is_explicit_fixture=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    assert not args.output.exists()
    result=check();args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status=result['status'],cases=len(result['cases']),
        source_controls_detected=len(result['source_controls_detected']),actual_privileged_terminal_calls=0)))

if __name__=='__main__':main()
