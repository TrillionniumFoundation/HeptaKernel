#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the initial-UTS/frame graph against independent full-byte outcomes."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('native uname tests require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_uname64_initial_v1 as author
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as link
from hia_link_views_support import abi_records
MASK=(1<<64)-1
EXPECTED_UTS=b''.join(s+b'\0'*(65-len(s)) for s in
    (b'Linux',b'heptakernel',b'0.1.0-heptakernel',b'HIA native kernel',b'x86_64',b'(none)'))
SAVED_WORDS=(14,13,8,9,10,11,7,6,5,3,2,1,0,12,4,18)
DIRTY=bytes((i*37+19)&255 for i in range(4096))
WORK=bytes((i*11+7)&255 for i in range(544))

def sha(raw): return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve(); raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value): Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def frame(number=63,pointer=0x600000):
    words=[0x1234000000000000+i*257 for i in range(20)]
    words[4]=words[17]=0x202; words[12]=words[15]=0x40001000
    words[9]=pointer&MASK; words[14]=number&MASK
    words[16]=0x43; words[18]=0x40003ff0; words[19]=0x3b
    return struct.pack('<20Q',*words)
def cases():
    for offset in range(4096-390+1): yield 'offset-'+str(offset),frame(pointer=0x600000+offset),(160,4096,544),0
    for value in (0,1,0x5fffff,0x600e7b,0x600fff,0x601000,0x100600000,0x800000000000,MASK-388,MASK):
        yield 'bad-pointer-'+str(value),frame(pointer=value),(160,4096,544),0
    for number in (0,62,64,0x4000003f,0xffffffff,1<<32|63,0xffffffff0000003f):
        yield 'number-'+str(number),frame(number=number),(160,4096,544),0
    for root,size in enumerate((160,4096,544)):
        for length in (0,size-1,size+1,1<<32|size,MASK):
            lengths=[160,4096,544]; lengths[root]=length
            yield f'bad-shape-{root}-{length}',frame(),tuple(lengths),1
    for word,value,status in ((16,0x40,3),(19,0x38,3),(15,0,4),(18,0,4),(17,2,5),(4,0x602,6),(12,0x40001001,6)):
        raw=bytearray(frame());struct.pack_into('<Q',raw,word*8,value)
        yield f'bad-frame-{word}',bytes(raw),(160,4096,544),status

def expected(raw,lengths,status):
    if lengths!=(160,4096,544): return status,raw,DIRTY,WORK
    work=bytearray(WORK);work[128:144]=bytes(16)
    if status: return status,raw,DIRTY,bytes(work)
    words=struct.unpack('<20Q',raw); number,pointer=words[14],words[9]
    result=(-38 if number&0xffffffff!=63 else -14 if not 0x600000<=pointer<=0x600e7a else 0)&MASK
    new=bytearray(raw);struct.pack_into('<Q',new,112,result)
    user=bytearray(DIRTY)
    if result==0:user[pointer-0x600000:pointer-0x600000+390]=EXPECTED_UTS
    work[:128]=struct.pack('<16Q',*(words[i] for i in SAVED_WORDS))
    struct.pack_into('<2Q',work,128,1,result);work[144:534]=EXPECTED_UTS
    return 0,bytes(new),bytes(user),bytes(work)

def build(output,core,directory):
    output.mkdir(parents=True,exist_ok=False); author.check()
    qualification=disjoint.validate_compiler(directory)
    compiler=directory/'compiler-rebuilt-2'
    assert sha(compiler.read_bytes())==disjoint.load_lock()['compiler_sha256']
    assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    objects=output/'objects';objects.mkdir()
    paths=(author.FRAME_SOURCE,author.OWNER_SOURCE,author.PROVIDER)
    compiled=[link.strict.compile_twice(compiler,objects,p.stem,p.read_bytes()) for p in paths]
    gate=output/'admission';gate.mkdir()
    graph=link.admit_and_link(core,gate,[Path(r['path']) for r in compiled],exported=author.FRAME_EXPORT,
                            expected_object_sha256=[r['object_sha256'] for r in compiled])
    assert (graph['prelink']['objects'],graph['prelink']['records'],graph['prelink']['relocations'])==(3,5,2)
    records={row['name']:row for row in abi_records(Path(compiled[1]['path']))}
    assert records[author.OWNER_EXPORT]['parameters']==[7] and records[author.OWNER_EXPORT]['effects']==12
    return dict(objects=compiled,graph=graph,compiler=identity(compiler),core=identity(core),qualification=qualification,
                sources={str(p.relative_to(ROOT)):identity(p) for p in paths},library=identity(graph['linked']['path']))

def guarded(raw):
    guard=bytes([0xa7])*32;buffer=C.create_string_buffer(guard+raw+guard)
    return buffer,C.addressof(buffer)+32
def replay(trace):
    count=0
    with gzip.open(trace,'rt') as stream:
        for spec,line in zip(cases(),stream,strict=True):
            name,raw,lengths,status=spec;row=json.loads(line)
            assert row['case']==name and row['lengths']==list(lengths)
            actual=(row['status'],*(bytes.fromhex(row[k]) for k in ('raw','user','workspace')))
            assert actual==expected(raw,lengths,status),name
            assert row['guards_unchanged'] is True
            count+=1
    return count

def execute(output,built):
    library=C.CDLL(built['library']['path']); fn=getattr(library,author.FRAME_EXPORT)
    fn.argtypes=[C.c_void_p,C.c_size_t]*3; fn.restype=C.c_uint32
    owner=getattr(library,author.OWNER_EXPORT);owner.argtypes=[C.c_void_p,C.c_size_t];owner.restype=C.c_uint32
    owner_calls=0
    for length in (0,1,389,390,391,MASK):
        buffer,ptr=guarded(bytes([0x81])*390);before=buffer.raw
        status=owner(ptr,length);owner_calls+=1
        assert status==(0 if length==390 else 22)
        assert buffer.raw[:32]==before[:32] and buffer.raw[422:]==before[422:]
        assert C.string_at(ptr,390)==(EXPECTED_UTS if length==390 else bytes([0x81])*390)
    assert owner(1,0)==22;owner_calls+=1
    trace=output/'observations.jsonl.gz'; count=0
    with gzip.open(trace,'wt',compresslevel=6) as stream:
        for name,raw,lengths,wanted in cases():
            buffers=[guarded(data) for data in (raw,DIRTY,WORK)]
            before=[b.raw for b,_ in buffers]
            args=[item for (_,ptr),length in zip(buffers,lengths) for item in (ptr,length)]
            status=fn(*args)
            after=tuple(C.string_at(ptr,size) for (_,ptr),size in zip(buffers,(160,4096,544)))
            guards=all(b.raw[:32]==original[:32] and b.raw[32+size:]==original[32+size:]
                for (b,_),original,size in zip(buffers,before,(160,4096,544)))
            row=dict(case=name,lengths=lengths,status=status,raw=after[0].hex(),user=after[1].hex(),workspace=after[2].hex(),guards_unchanged=guards)
            stream.write(json.dumps(row,separators=(',',':'))+'\n')
            assert guards and (status,*after)==expected(raw,lengths,wanted),name
            count+=1
    assert replay(trace)==count
    return dict(native_frame_calls=count,native_owner_calls=owner_calls,all_valid_offsets=3707,
                observations=identity(trace),saved_replay_calls=count,all_bytes_and_canaries_compared=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--core-compiler',type=Path);p.add_argument('--disjoint-compiler-directory',type=Path)
    p.add_argument('--output',type=Path);p.add_argument('--replay',type=Path);a=p.parse_args()
    if a.replay:
        report=json.loads(a.replay.read_bytes()); trace=report['result']['observations']
        assert identity(trace['path'])==trace
        count=replay(trace['path']);assert count==report['result']['native_frame_calls']
        print(json.dumps(dict(status='PASS',replayed_cases=count,new_native_calls=0)));return
    assert a.output and a.core_compiler and a.disjoint_compiler_directory
    output=a.output.resolve(); report=dict(schema='heptakernel.uname64-initial-native.v1',status='FAIL',full_linux_acceptance='HOLD')
    try:
        report['build']=build(output,a.core_compiler.resolve(),a.disjoint_compiler_directory.resolve())
        report['result']=execute(output,report['build']);report['status']='PASS'
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        if output.is_dir():save(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],**report['result']),sort_keys=True))
if __name__=='__main__':main()
