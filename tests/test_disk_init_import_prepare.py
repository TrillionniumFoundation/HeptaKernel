#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the ordinary import-preparation component using one complete owned buffer."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import platform
import secrets
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-preparation functional checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_import_prepare_build_support as native

MASK=(1<<64)-1
SIZES=(512,)
PRESERVED=((0,16),(24,32),(64,448))
COUNTERS=(0,1,255,256,(1<<32)-1,1<<32,(1<<63)-1,1<<63,MASK-1,MASK)
PHASES=(0,3,4,MASK)
sha,identity=native.sha,native.identity

def word(raw,offset):
    return struct.unpack_from('<Q',raw,offset)[0]

def put(raw,offset,value):
    struct.pack_into('<Q',raw,offset,value&MASK)

class Root:
    def __init__(self,raw):
        self.owner=C.create_string_buffer(self.guarded(raw),len(raw)+64)
        self.pointer=C.addressof(self.owner)+32

    @staticmethod
    def guarded(raw):
        return b'\x69'*32+bytes(raw)+b'\xb7'*32

    def read(self):
        raw=self.owner.raw
        assert raw[:32]==b'\x69'*32 and raw[-32:]==b'\xb7'*32
        return raw[32:-32]

def prediction(before,lengths):
    """The ABI result and complete final root, independent of generated HIA."""
    assert tuple(map(len,before))==SIZES
    if tuple(lengths)!=SIZES:
        return MASK-21,list(map(bytes,before))
    runtime=bytearray(before[0])
    put(runtime,16,4)
    put(runtime,56,word(before[0],56)+1)
    return 0,[bytes(runtime)]

def initial(seed,name,*,counter,phase=MASK,raw=None):
    runtime=bytearray(hashlib.shake_256(seed+name.encode()+b'runtime').digest(512)
                      if raw is None else bytes(raw))
    assert len(runtime)==512
    put(runtime,16,phase)
    put(runtime,56,counter)
    return [bytes(runtime)]

def shape_rows():
    # The three high-word lengths share low bits with the valid 512-byte shape.
    # All calls use the same fully backed buffer; the owner refuses these lengths
    # before contents, and no component access uses the supplied length as an offset.
    values=(0,1,511,513,65536,(1<<32)+512,(1<<48)+512,(1<<63)+512)
    assert len(values)==len(set(values)) and all(0<=value<=MASK for value in values)
    assert 512 not in values
    return [(value,) for value in values]

def cases(seed):
    rows=[]
    for counter in COUNTERS:
        for phase in PHASES:
            name=f'boundary-{counter}-{phase}'
            rows.append(dict(name=name,kind='boundary',lengths=SIZES,
                before=initial(seed,name,counter=counter,phase=phase)))
    preserved_offsets=[at+index for at,size in PRESERVED for index in range(size)]
    assert len(preserved_offsets)==len(set(preserved_offsets))==496
    for offset in preserved_offsets:
        before=bytearray(512)
        before[offset]=1+(offset%255)
        name=f'preserved-byte-{offset}'
        rows.append(dict(name=name,kind='preserved-byte',lengths=SIZES,
            before=initial(seed,name,counter=offset,phase=3,raw=before)))
    for bit in range(64):
        name=f'counter-carry-{bit}'
        rows.append(dict(name=name,kind='counter-carry',lengths=SIZES,
            before=initial(seed,name,counter=(1<<bit)-1)))
    for lengths in shape_rows():
        name='shape-'+'-'.join(map(str,lengths))
        rows.append(dict(name=name,kind='shape',lengths=lengths,
            before=initial(seed,name,counter=MASK)))
    assert len({row['name'] for row in rows})==len(rows)
    return rows

def load_function(path):
    path=Path(path).resolve()
    before=identity(path)
    raw=path.read_bytes()
    assert sha(raw)==before['sha256']
    library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]
    function.restype=C.c_uint64
    parsed=native.elf(raw)
    section=parsed['sections']['.text']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base+section['address'],section['size'])==section['data']
        assert identity(path)==before
    reread()
    return library,function,reread,before

def source_paths():
    return sorted(set(native.source_paths())|{Path(__file__).resolve()})

def verify_saved(path,planned,seed):
    """Reopen every finite observation and independently replay the ABI oracle."""
    totals=dict(actual_coordinator_calls=0,successful_calls=0,shape_refusal_calls=0,
        repeated_root_calls=0,boundary_calls=0,preserved_byte_calls=0,counter_carry_calls=0,
        high_word_length_refusal_calls=0)
    names=set()
    order=list(planned)+[f'repeat-{index}' for index in range(8)]
    prior=None
    with gzip.open(path,'rt',encoding='utf-8') as stream:
        for line in stream:
            row=json.loads(line)
            name=row['name']
            assert name not in names and row['index']==totals['actual_coordinator_calls']
            assert name==order[row['index']]
            names.add(name)
            before_guarded=[bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded=[bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded)==len(after_guarded)==1
            before=[raw[32:-32] for raw in before_guarded]
            after=[raw[32:-32] for raw in after_guarded]
            assert tuple(map(len,before))==tuple(map(len,after))==SIZES
            assert all(raw==Root.guarded(raw[32:-32]) for raw in before_guarded+after_guarded)
            result,expected=prediction(before,row['lengths'])
            assert row['actual']==result and after==expected
            ranges=row['allocation_ranges']
            assert len(ranges)==1 and ranges[0][1]-ranges[0][0]==576
            assert len(row['addresses'])==len(row['lengths'])==1
            for pointer,size,length in zip(row['addresses'],SIZES,row['lengths'],strict=True):
                assert 0<=length<=MASK
                assert [pointer-32,pointer+size+32] in ranges
            if row['kind']=='repeat':
                if row['repeat_index']==0:
                    assert prior is None
                    assert before==initial(seed,'repeat-initial',counter=MASK-2)
                else:
                    assert prior is not None
                    assert row['repeat_index']==prior['repeat_index']+1
                    assert row['addresses']==prior['addresses']
                    assert before_guarded==[bytes.fromhex(value) for value in prior['after_guarded_hex']]
                prior=row
                totals['repeated_root_calls']+=1
            else:
                case=planned[name]
                assert before==case['before'] and row['lengths']==list(case['lengths'])
                assert row['kind']==case['kind']
                field={'boundary':'boundary_calls','preserved-byte':'preserved_byte_calls',
                       'counter-carry':'counter_carry_calls'}.get(row['kind'])
                if field is not None:totals[field]+=1
            if result==0:
                assert all(after[0][at:at+size]==before[0][at:at+size] for at,size in PRESERVED)
                totals['successful_calls']+=1
            else:
                assert result==MASK-21 and tuple(row['lengths'])!=SIZES and after==before
                totals['shape_refusal_calls']+=1
                if row['lengths'][0]>>32:totals['high_word_length_refusal_calls']+=1
            totals['actual_coordinator_calls']+=1
    assert names==set(order) and totals['actual_coordinator_calls']==len(order)
    assert totals['actual_coordinator_calls']==totals['successful_calls']+totals['shape_refusal_calls']
    assert totals['repeated_root_calls']==8
    assert totals['shape_refusal_calls']==len(shape_rows())
    assert totals['high_word_length_refusal_calls']==sum(lengths[0]>>32!=0 for lengths in shape_rows())
    assert totals['boundary_calls']==len(COUNTERS)*len(PHASES)
    assert totals['preserved_byte_calls']==496 and totals['counter_carry_calls']==64
    return totals

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    assert platform.system()=='Linux' and platform.machine() in ('x86_64','amd64')
    assert C.sizeof(C.c_void_p)==C.sizeof(C.c_uint64)==8
    args.native_report=args.native_report.resolve()
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-import-prepare-host.v1',status='FAIL',
        output=str(output),runtime_qualified=False,guest_executions=0,
        privileged_operations=0,device_io_operations=0,
        host_physical_authority_claimed=False,full_linux_acceptance='HOLD',
        actual_coordinator_calls=0,compiled_control_calls=0,
        synthetic_coordinator_calls=0,controlled_import_calls=0,
        deliberate_host_faults=0,cases=[])
    trace=None
    try:
        native_raw=args.native_report.read_bytes()
        native_identity=identity(args.native_report)
        assert native_identity['sha256']==sha(native_raw)
        built=native.verify(json.loads(native_raw))
        (output/'native-report.json').write_bytes(native_raw)
        report['native_report']=native_identity
        report['native_report_snapshot']=identity(output/'native-report.json')
        report['native_object']=built['caller']
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name
            target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes()
            assert sha(raw)==row['sha256']
            target.write_bytes(raw)
        report['source_inputs']=inputs
        python=identity(Path(sys.executable).resolve())
        report['python']=python
        seed=secrets.token_bytes(32)
        (output/'seed.bin').write_bytes(seed)
        report['seed']=identity(output/'seed.bin')
        planned=cases(seed)
        inventory=[dict(name=row['name'],kind=row['kind'],lengths=list(row['lengths']),
            before_sha256=[sha(raw) for raw in row['before']]) for row in planned]
        inventory.extend(dict(name=f'repeat-{index}',kind='repeat',lengths=list(SIZES))
                         for index in range(8))
        native.write_json(output/'case-inventory.json',inventory)
        report['case_inventory']=identity(output/'case-inventory.json')
        library,function,reread,library_identity=load_function(built['shared_library']['path'])
        assert library_identity==built['shared_library']
        report['shared_library']=library_identity
        report['native_text_binding']=native.text_bindings({native.EXPORT:built['caller']},library_identity['path'])
        assert report['native_text_binding']==built['native_text_binding']
        trace=gzip.GzipFile(filename=str(output/'calls.jsonl.gz'),mode='wb',mtime=0)
        with (output/'attempts.jsonl').open('w',encoding='utf-8') as journal:
            def execute(name,kind,roots,lengths,repeat_index=None):
                assert len(roots)==len(lengths)==1
                before=[root.read() for root in roots]
                before_guarded=[root.owner.raw for root in roots]
                ranges=sorted((C.addressof(root.owner),C.addressof(root.owner)+len(root.owner))
                              for root in roots)
                assert len(ranges)==1 and ranges[0][1]-ranges[0][0]==576
                assert all(0<=length<=MASK for length in lengths)
                expected_result,expected=prediction(before,lengths)
                attempt=dict(index=report['actual_coordinator_calls'],name=name,kind=kind,
                    lengths=list(lengths),repeat_index=repeat_index)
                journal.write(json.dumps(dict(attempt,stage='before_call'),sort_keys=True)+'\n')
                journal.flush()
                reread()
                report['actual_coordinator_calls']+=1
                actual=int(function(roots[0].pointer,lengths[0]))
                after_guarded=[root.owner.raw for root in roots]
                after=[raw[32:-32] for raw in after_guarded]
                row=dict(attempt,actual=actual,addresses=[root.pointer for root in roots],
                    allocation_ranges=[list(pair) for pair in ranges],
                    before_guarded_hex=[raw.hex() for raw in before_guarded],
                    after_guarded_hex=[raw.hex() for raw in after_guarded])
                # Retain the actual finite result before asserting its semantics.
                trace.write((json.dumps(row,sort_keys=True)+'\n').encode())
                trace.flush()
                journal.write(json.dumps(dict(attempt,stage='returned',actual=actual),sort_keys=True)+'\n')
                journal.flush()
                report['cases'].append(dict(attempt,actual=actual,
                    complete_root_bytes_compared=512,guard_bytes_compared=64))
                reread()
                assert all(raw==Root.guarded(raw[32:-32]) for raw in after_guarded)
                assert actual==expected_result and after==expected,(name,actual,expected_result)
                if actual==0:
                    assert all(after[0][at:at+size]==before[0][at:at+size] for at,size in PRESERVED)
            for case in planned:
                execute(case['name'],case['kind'],[Root(raw) for raw in case['before']],case['lengths'])
            roots=[Root(raw) for raw in initial(seed,'repeat-initial',counter=MASK-2)]
            for index in range(8):
                execute(f'repeat-{index}','repeat',roots,SIZES,repeat_index=index)
        trace.close()
        trace=None
        replay=verify_saved(output/'calls.jsonl.gz',{row['name']:row for row in planned},seed)
        assert replay['actual_coordinator_calls']==report['actual_coordinator_calls']==len(report['cases'])
        reread()
        assert library is not None
        native.verify(built)
        assert args.native_report.read_bytes()==native_raw and identity(args.native_report)==native_identity
        assert (output/'native-report.json').read_bytes()==native_raw
        assert identity(output/'native-report.json')==report['native_report_snapshot']
        assert identity(Path(sys.executable).resolve())==python
        assert identity(output/'seed.bin')==report['seed']
        assert identity(output/'case-inventory.json')==report['case_inventory']
        assert native.text_bindings({native.EXPORT:built['caller']},library_identity['path'])==report['native_text_binding']
        assert set(inputs)=={str(path.relative_to(ROOT)) for path in source_paths()}
        for name,row in inputs.items():
            assert identity(ROOT/name)==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        artifacts={str(path.relative_to(output)):identity(path)
                   for path in sorted(output.rglob('*')) if path.is_file()}
        native.write_json(output/'artifacts.json',artifacts)
        assert all(identity(output/name)==row for name,row in artifacts.items())
        report.update(replay)
        report.update(status='PASS',ordinary_buffer_calls=replay['actual_coordinator_calls'],
            total_native_coordinator_calls=replay['actual_coordinator_calls'],
            complete_root_bytes_per_call=512,guard_bytes_per_call=64,
            preserved_runtime_bytes_per_success=496,
            complete_root_bytes_compared=512*replay['actual_coordinator_calls'],
            guard_bytes_compared=64*replay['actual_coordinator_calls'],
            counter_bits=64,status_bits=64,length_bits=64,independent_trace_readback=replay,
            trace=identity(output/'calls.jsonl.gz'),attempts=identity(output/'attempts.jsonl'),
            artifact_manifest=identity(output/'artifacts.json'),
            all_sources_objects_loaded_text_and_saved_roots_reread=True,
            loaded_native_text_checked_before_and_after_every_call=True,
            original_component_only=True,intermediate_publication_order_observed=False,
            original_snapshot_calls=0,original_import_calls=0,
            observation_scope='ordinary function results, complete final root, full-width declared-length refusals and repeated owned buffers',
            original_snapshot_guard_import_order_and_provider_identity_require_runtime_binding=True,
            full_runtime_binding_and_boot_stack_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        raise
    finally:
        if trace is not None:trace.close()
        for name,filename in (('trace','calls.jsonl.gz'),('attempts','attempts.jsonl')):
            if (output/filename).is_file():report[name]=identity(output/filename)
        native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','actual_coordinator_calls',
        'successful_calls','shape_refusal_calls','repeated_root_calls',
        'compiled_control_calls','total_native_coordinator_calls','guest_executions')}))

if __name__=='__main__':
    main()
