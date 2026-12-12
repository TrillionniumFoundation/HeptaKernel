#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary native positional staging/commit versus an independent byte oracle."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import itertools
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native positional provider qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_usercopy_providers_build_support as native
import test_x86_vfs_pio_preflight as admission
from hia_link_scalar_support import elf
MASK=(1<<64)-1
SIZES=(136,4096,9024)
STAGE=bytes((19*i+73)&255 for i in range(4096))
sha,identity=native.sha,native.identity

def word(data,offset):return int.from_bytes(data[offset:offset+8],'little')

def put(data,offset,value):
    result=bytearray(data);struct.pack_into('<Q',result,offset,value&MASK);return bytes(result)

def expected(operation,request,stage,state):
    """Decode graph bytes and model publication without calling HIA helpers."""
    def result(value,staged=stage,canonical=state):return value&MASK,request,bytes(staged),bytes(canonical)
    if tuple(map(len,(request,stage,state)))!=SIZES:return result(-5)
    nr=word(request,0)&0xffffffff
    if operation=='stage' and nr!=17:return result(-38)
    amount=admission.expected(request,state)
    if amount<0:return result(amount)
    copied=amount if operation=='stage' else word(request,128)
    if copied>amount:return result(-5)
    if not amount:return result(0)
    fd=word(request,24)&0xffffffff;obj=word(state,32*fd+8);ob=384+48*(obj-1)
    inode,append=word(state,ob+8),word(state,ob+32);ib=768+4112*(inode-1)
    generation,size=word(state,ib),word(state,ib+8);offset=word(request,64)
    if nr==17:
        if not copied:return result(-14)
        after=bytearray(stage);after[:copied]=state[ib+16+offset:ib+16+offset+copied]
        return result(copied,staged=after)
    assert operation=='commit' and nr==18
    position=size if append else offset;after=bytearray(state)
    if position>size:after[ib+16+size:ib+16+position]=bytes(position-size)
    if not copied:
        if position>size:struct.pack_into('<2Q',after,ib,generation+1,position)
        return result(-14,canonical=after)
    after[ib+16+position:ib+16+position+copied]=stage[:copied]
    struct.pack_into('<2Q',after,ib,generation+1,max(size,position+copied))
    return result(copied,canonical=after)

class Guarded:
    def __init__(self,data,byte):
        self.guard=bytes([byte])*64;self.size=len(data)
        self.raw=C.create_string_buffer(self.guard+data+self.guard,len(data)+128)
        self.pointer=C.addressof(self.raw)+64
    def read(self):
        raw=self.raw.raw;assert raw[:64]==self.guard and raw[-64:]==self.guard;return raw[64:-64]

def invoke(function,request,stage,state):
    roots=[Guarded(value,byte) for value,byte in zip((request,stage,state),(0x31,0x72,0xb5),strict=True)]
    value=int(function(*(arg for root in roots for arg in (root.pointer,root.size))))
    return (value,*(root.read() for root in roots))

def cases():
    # Retained admission cases cover malformed graphs, all owner identities,
    # modes, pins, original-count overflow and crossed error precedence.
    for group,request,state in admission.cases():
        amount=admission.expected(request,state)
        if len(request)==136:request=put(request,128,max(amount,0))
        yield 'admission-'+group,request,STAGE,state
    for nr,append,offset,count,cursor,generation in itertools.product(
            (17,18),(0,1024),(0,5,31,4095,4096),(0,1,17,4096),(0,(1<<63)-1),(0,MASK)):
        state=admission.state_of(admission.layout(mode=3,append=append,cursor=cursor,size=13))
        state=put(state,384,generation)
        request=admission.request(nr=(0x87654321<<32)|nr,address=0x40200ff9,count=count,offset=offset)
        amount=admission.expected(request,state)
        for copied in sorted({0,1,max(amount,0)//2,max(amount,0),max(amount,0)+1,MASK}):
            yield 'prefix-cursor-independence',put(request,128,copied),STAGE,state
    good=admission.state_of(admission.layout(mode=3,cursor=91,size=13))
    for nr,offset,count,copied in itertools.product((17,18),((1<<32)+5,(1<<63)-1,1<<63,MASK),(0,1,4096,4097,MASK),(0,1,MASK)):
        request=admission.request(nr=nr,count=count,offset=offset)
        yield 'full-r10-original-count',put(request,128,copied),STAGE,good
    for size in (0,1,4095,4097):
        yield 'stage-root-shape',admission.request(),STAGE[:size].ljust(size,b'S'),good

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--provider-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    report_path=args.provider_report.resolve();built=native.verify(json.loads(report_path.read_bytes()))
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-pio-providers-native.v1',status='FAIL',
        provider_report=identity(report_path),runtime_qualified=False,actual_privileged_calls=0,
        guest_executions=0,full_linux_acceptance='HOLD')
    try:
        shared=Path(built['graph']['linked']['path']);report['linked_library']=identity(shared)
        library=C.CDLL(str(shared))
        functions={op:getattr(library,name) for op,name in (('stage','vfs_pread_stage'),('commit','vfs_pio_commit'))}
        for function in functions.values():function.argtypes,function.restype=[C.c_void_p,C.c_size_t]*3,C.c_uint64
        parsed=elf(shared.read_bytes());section=parsed['sections']['.text']
        base=C.cast(functions['stage'],C.c_void_p).value-parsed['symbols']['vfs_pread_stage']['value']
        assert C.string_at(base+section['address'],section['size'])==section['data']
        sources={Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            filename=getattr(module,'__file__',None)
            if filename:
                path=Path(filename).resolve()
                if path.is_file() and path.is_relative_to(ROOT):sources.add(path)
        report['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in sorted(sources)}
        for name,item in report['source_inputs'].items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==item['sha256'];target.write_bytes(raw)
        counts,results,compared=dict(stage=0,commit=0),{},0
        with gzip.open(output/'complete-calls.jsonl.gz','wt',encoding='utf-8') as trace:
            for group,request,stage,state in cases():
                for operation,function in functions.items():
                    wanted=expected(operation,request,stage,state);observed=invoke(function,request,stage,state)
                    assert observed==wanted,(group,operation,request.hex(),observed[0],wanted[0],
                        [sha(x) for x in observed[1:]],[sha(x) for x in wanted[1:]])
                    assert observed[1]==request
                    if len(state)==9024:
                        assert observed[3][:768]==state[:768] and observed[3][8992:]==state[8992:]
                    counts[operation]+=1;key=operation+':'+str(observed[0]);results[key]=results.get(key,0)+1
                    compared+=sum(map(len,observed[1:]))
                    trace.write(json.dumps(dict(group=group,operation=operation,before=[x.hex() for x in (request,stage,state)],
                        expected_result=wanted[0],actual_result=observed[0],after=[x.hex() for x in observed[1:]],all_roots_equal=True),sort_keys=True)+'\n')
        assert C.string_at(base+section['address'],section['size'])==section['data']
        native.verify(json.loads(report_path.read_bytes()))
        assert identity(report_path)==report['provider_report'] and identity(shared)==report['linked_library']
        for name,item in report['source_inputs'].items():
            assert identity(ROOT/name)==item and sha((output/'inputs'/name).read_bytes())==item['sha256']
        report.update(status='PASS',calls=counts,total_calls=sum(counts.values()),results=results,
            complete_root_bytes_compared=compared,guard_bytes_checked=384*sum(counts.values()),
            all_original_requests_fully_restored=True,full_r10_and_count_checked=True,
            no_descriptor_ofd_cursor_or_pin_stores=True,complete_loaded_text_unchanged=True,
            partial_prefix_and_sparse_zero_prefix_checked=True,append_eof_error_order_checked=True,
            trace=identity(output/'complete-calls.jsonl.gz'))
    except BaseException as error:report['error']=repr(error);raise
    finally:native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','total_calls','complete_root_bytes_compared')}))

if __name__=='__main__':main()
