#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute paired admission and both complete domain graphs on guarded roots."""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,json,platform,secrets,struct,sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions are required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import default_task_pair_domain_bootstrap_v1_build_support as native
import default_task_pair_domain_bootstrap_v1_cases as cases
import default_task_pair_domain_bootstrap_v1_oracle as model
identity,sha=native.identity,native.sha
SCHEMA='heptakernel.default-task-pair-domain-bootstrap-host.v1'
GUARD=64

def guarded(raw):
    return bytes([0xa7])*GUARD+raw+bytes([0x6d])*GUARD

class Root:
    def __init__(self,raw):
        initial=guarded(raw);self.storage=C.create_string_buffer(len(initial));self.bytes=len(raw)
        C.memmove(C.addressof(self.storage),initial,len(initial));self.address=C.addressof(self.storage)+GUARD
    def snapshot(self):return C.string_at(self.address-GUARD,self.bytes+2*GUARD)
    def body(self):return C.string_at(self.address,self.bytes)
    def update(self,offset,before,after):
        assert len(before)==len(after) and 0<=offset and offset+len(before)<=self.bytes
        assert C.string_at(self.address+offset,len(before))==before
        C.memmove(self.address+offset,after,len(after))

def source_paths():
    result=set(native.source_paths());todo=[Path(__file__).resolve()];seen=set()
    while todo:
        path=todo.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT);seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[n.name for n in node.names] if isinstance(node,ast.Import) else []
            if isinstance(node,ast.ImportFrom) and node.module:names=[node.module]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for item in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
                    if item.is_file():todo.append(item)
    return sorted(result|seen)

def emit(stream,row):
    stream.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n');stream.flush()

def header(case,serial,addresses):
    return dict(serial=serial,name=case['name'],category=case['category'],lifetime=case['lifetime'],
        previous=case['previous'],fixture_updates=case['fixture_updates'],lengths=list(case['lengths']),
        pointers=addresses,root_bytes=[len(b) for b in case['before']])

def stats():
    return dict(calls=0,accepted=0,refused=0,reused_calls=0,lifetimes=0,complete_payload_bytes=0,
        complete_guard_bytes=0,categories=Counter(),statuses=Counter(),stages=Counter())

def count(totals,case,status,detail):
    totals['calls']+=1;totals['accepted']+=status==0;totals['refused']+=status!=0
    totals['reused_calls']+=case['previous'] is not None
    totals['complete_payload_bytes']+=2*sum(map(len,case['before']))
    totals['complete_guard_bytes']+=2*len(case['before'])*2*GUARD
    totals['categories'][case['category']]+=1;totals['statuses'][str(status)]+=1;totals['stages'][detail['stage']]+=1

def replay(report):
    output=Path(report['output']);seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    totals=stats();previous=None;addresses=None;current=None;last_after=None;retired=set()
    with gzip.open(output/'attempts.jsonl.gz','rt') as attempts,gzip.open(output/'returns.jsonl.gz','rt') as returns,gzip.open(output/'retirements.jsonl.gz','rt') as retirements:
        def retire():
            assert current is not None and current not in retired
            row=json.loads(next(retirements));assert row==dict(lifetime=current,pointers=addresses,
                full_guarded_sha256=[sha(b) for b in last_after],full_guarded_bytes=[len(b) for b in last_after])
            retired.add(current);totals['lifetimes']+=1
        for serial,case in enumerate(cases.cases(seed)):
            attempt=json.loads(next(attempts));returned=json.loads(next(returns))
            if case['lifetime']!=current:
                if current is not None:retire()
                assert case['previous'] is None and case['lifetime'] not in retired
                current=case['lifetime'];addresses=attempt['pointers']
                assert len(addresses)==3 and all(type(p) is int and p>GUARD for p in addresses)
                spans=sorted((p-GUARD,p+len(b)+GUARD) for p,b in zip(addresses,case['before'],strict=True))
                assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
            else:
                assert case['previous']==previous and attempt['pointers']==addresses
                expected=[bytearray(b[GUARD:-GUARD]) for b in last_after]
                for update in case['fixture_updates']:
                    root,at=update['root'],update['offset'];before=bytes.fromhex(update['before_hex']);after=bytes.fromhex(update['after_hex'])
                    assert len(before)==len(after) and bytes(expected[root][at:at+len(before)])==before
                    expected[root][at:at+len(after)]=after
                assert tuple(map(bytes,expected))==case['before']
            common=header(case,serial,addresses)
            assert attempt==dict(common,before=[guarded(b).hex() for b in case['before']])
            status,after,detail=model.predict(case['before'],case['lengths']);last_after=[guarded(b) for b in after]
            assert returned==dict(serial=serial,name=case['name'],result=status,
                after=[b.hex() for b in last_after],pointers=addresses)
            count(totals,case,status,detail);previous=case['name']
        if current is not None:retire()
        assert not attempts.read() and not returns.read() and not retirements.read()
    totals.update(saved_only=True,new_subject_calls=0,physical_page_accesses=0,
        provider_counts_are_model_attribution=True,observed_internal_call_trace=False)
    return json.loads(json.dumps(totals))

def run(output,native_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),native_report=identity(native_report),
        guest_executions=0,privileged_operations=0,physical_page_accesses=0,physical_ownership_grants=0,
        actual_cr3_changes=0,default_runtime_connected=False,full_linux_acceptance='HOLD')
    try:
        built=native.verify(json.loads(Path(native_report).read_bytes()))
        assert platform.machine()=='x86_64' and sys.byteorder=='little' and C.sizeof(C.c_void_p)==8
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in sources.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];destination.write_bytes(raw)
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed)
        library=C.CDLL(built['library']['path']);entry=getattr(library,native.author.EXPORT)
        entry.argtypes=[C.c_void_p,C.c_uint64]*3;entry.restype=C.c_uint64
        parsed=native.elf(Path(built['library']['path']).read_bytes());text=parsed['sections']['.text']
        base=C.cast(entry,C.c_void_p).value-parsed['symbols'][native.author.EXPORT]['value']
        loaded_before=C.string_at(base+text['address'],text['size']);assert loaded_before==text['data']
        (output/'loaded-text-before.bin').write_bytes(loaded_before)
        actual=0;roots=None;current=None;previous=None
        with gzip.open(output/'attempts.jsonl.gz','wt') as attempts,gzip.open(output/'returns.jsonl.gz','wt') as returns,gzip.open(output/'retirements.jsonl.gz','wt') as retirements:
            def retire():
                snapshots=[r.snapshot() for r in roots]
                assert all(b==guarded(r.body()) for r,b in zip(roots,snapshots,strict=True))
                emit(retirements,dict(lifetime=current,pointers=[r.address for r in roots],
                    full_guarded_sha256=[sha(b) for b in snapshots],full_guarded_bytes=[len(b) for b in snapshots]))
            for serial,case in enumerate(cases.cases(seed)):
                if case['lifetime']!=current:
                    if current is not None:retire()
                    assert case['previous'] is None;roots=[Root(b) for b in case['before']];current=case['lifetime']
                else:
                    assert case['previous']==previous
                    for update in case['fixture_updates']:
                        roots[update['root']].update(update['offset'],bytes.fromhex(update['before_hex']),bytes.fromhex(update['after_hex']))
                addresses=[r.address for r in roots]
                assert tuple(r.body() for r in roots)==case['before']
                emit(attempts,dict(header(case,serial,addresses),before=[r.snapshot().hex() for r in roots]))
                expected,after,detail=model.predict(case['before'],case['lengths'])
                args=[item for r,n in zip(roots,case['lengths'],strict=True) for item in (r.address,n)]
                result=entry(*args);actual+=1;snapshots=[r.snapshot() for r in roots]
                emit(returns,dict(serial=serial,name=case['name'],result=result,after=[b.hex() for b in snapshots],pointers=addresses))
                assert result==expected,(case['name'],result,expected,detail)
                assert snapshots==[guarded(b) for b in after],case['name']
                previous=case['name']
            if current is not None:retire()
        loaded_after=C.string_at(base+text['address'],text['size']);assert loaded_after==loaded_before
        (output/'loaded-text-after.bin').write_bytes(loaded_after)
        report.update(status='PASS',sources=sources,actual_subject_calls=actual,
            native_library=built['library'],loaded_text_sha256=sha(loaded_before),loaded_text_bytes=len(loaded_before),
            full_native_text_equal_before_and_after=True,actual_top_level_entry=native.author.EXPORT,
            source_qualified_provider_call_order=True,independent_internal_call_count_observed=False)
        report['replay']=replay(report);assert report['replay']['calls']==actual
        report['artifacts']=native.inventory(output);verify(report)
    except BaseException as error:
        report['status']='FAIL';report['error']=repr(error);raise
    finally:
        report['artifacts']=native.inventory(output);(output/'report.json').write_bytes(native.author.encoded(report))
    return verify(json.loads((output/'report.json').read_bytes()))

def verify(report):
    assert report['schema']==SCHEMA and report['status']=='PASS';output=Path(report['output'])
    assert identity(report['native_report']['path'])==report['native_report']
    built=native.verify(json.loads(Path(report['native_report']['path']).read_bytes()))
    assert report['native_library']==built['library']
    assert set(report['sources'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in report['sources'].items():
        assert identity(ROOT/name)==row and (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    text=native.elf(Path(built['library']['path']).read_bytes())['sections']['.text']['data']
    assert (output/'loaded-text-before.bin').read_bytes()==(output/'loaded-text-after.bin').read_bytes()==text
    assert (report['loaded_text_sha256'],report['loaded_text_bytes'])==(sha(text),len(text))
    assert report['replay']==replay(report) and report['actual_subject_calls']==report['replay']['calls']
    assert report['artifacts']==native.inventory(output)
    assert all(report[k]==0 for k in ('guest_executions','privileged_operations','physical_page_accesses','physical_ownership_grants','actual_cr3_changes'))
    assert report['full_native_text_equal_before_and_after'] is report['source_qualified_provider_call_order'] is True
    assert report['independent_internal_call_count_observed'] is report['default_runtime_connected'] is False
    assert report['actual_top_level_entry']==native.author.EXPORT and report['full_linux_acceptance']=='HOLD'
    return report

def main():
    p=argparse.ArgumentParser()
    for name in ('output','native-report','verify-report'):p.add_argument('--'+name,type=Path)
    args=p.parse_args()
    if args.verify_report:result=verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert args.output and args.native_report;result=run(args.output,args.native_report)
    print(json.dumps(dict(status=result['status'],output=result['output'],replay=result['replay']),sort_keys=True))

if __name__=='__main__':main()
