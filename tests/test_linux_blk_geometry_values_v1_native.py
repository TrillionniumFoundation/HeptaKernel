#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux block geometry, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-geometry-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_geometry_values_v1.hepta'
PIN = 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
ERR = (1<<64)-22
U32 = (1<<32)-1
U64 = (1<<64)-1
def sha(data): return H.sha256(data).hexdigest()
def ident(data):
    return {'bytes':len(data),'sha256':sha(data),'git_blob_sha1':H.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()}
def run(cmd,**kw): return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text())
    assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    fixture=ROOT/lock['fixture']['path'];data=fixture.read_bytes()
    assert ident(data)=={k:v for k,v in lock['fixture'].items() if k!='path'}
    if original:
        raw=original.read_bytes()
        assert ident(raw)==lock['upstream']['include/linux/blkdev.h']
        extracts=[]
        for sig in lock['source_signatures']:
            start=raw.index(sig.encode());end=raw.index(b'\n}',start)+2
            extracts.append(raw[start:end])
        assert b'\n\n'.join(extracts)+b'\n'==data
    return data
def oracle(build,functions,opt):
    # Minimal LP64 scalar fixture adapters for dependencies outside the
    # selected functions, not claims of a live request_queue layout or I/O.
    code=b"""
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
typedef uint64_t sector_t;
struct request_queue {struct {unsigned int max_sectors;} limits;};
#define unlikely(x) (x)
#define is_power_of_2(n) ((n)!=0 && ((n)&((n)-1))==0)
#define sector_div(n,base) ((unsigned int)((n)%(base)))
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
"""+functions+b"""
void original(uint64_t sector,unsigned int boundary,unsigned int max,uint64_t *out) {
    struct request_queue q={{max}};
    out[0]=blk_boundary_sectors_left(sector,boundary);
    out[1]=queue_max_bytes(&q);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32,C.POINTER(C.c_uint64)]
    f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*2)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_geometry_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,b,m): return b-(s%b),512*min(m,((1<<31)-1)//512)
def call(f,row,il=24,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<3Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+16:]==orig_o[off+16:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(a.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');_,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    bounds=sorted({1,2,3,5,7,9,511,512,513,U32,U32-1}|{v for k in range(1,32) for v in ((1<<k)-1,1<<k,(1<<k)+1)})
    maxima=[0,1,511,512,4194302,4194303,4194304,4194305,U32-1,U32]
    rows=[]
    for b in bounds:
        sectors={0,1,b-1,b,b+1,U32-1,U32,1<<32,(1<<63)-1,1<<63,U64-1,U64}
        for m in (2,U64//b-1,U64//b):
            sectors|={x for x in (m*b-1,m*b,m*b+1) if x>=0 and x<=U64}
        rows.extend((s,b,m) for s in sorted(sectors) for m in maxima)
    rng=random.Random(0xB10C)
    for _ in range(10000):
        b=rng.randrange(1,1<<32);s=rng.randrange(1<<64);m=rng.randrange(1<<32)
        rows.append((s,b,m))
    d=H.sha256();pow2=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs)
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<5Q',*row,*expected))
        pow2+=int(row[1]&(row[1]-1)==0)
    shapes=0
    for row in [(0,1,0),(U64,U32,U32),(U64,3,4194304)]:
        for il in (0,1,23,24,25,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(24,16):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=0
    for s in (0,1,U64):
        for b,m in ((0,0),(1<<32,0),(U64,0),(1,1<<32),(1,U64),(0,U64)):
            assert call(f,(s,b,m),skew=invalid%8)==(ERR,None)
            invalid+=1
    muts={
        'boundary_exact':(b'left:u64 = int.sub.wrap(b,rem)',b'left:u64 = int.sub.wrap(rem,b)',(4,4,1)),
        'cap_off_one':(b'cap:u64 = const() {"value":4194303}',b'cap:u64 = const() {"value":4194304}',(1,1,4194304)),
        'sector_shift':(b'nine:u64 = const() {"value":9}',b'nine:u64 = const() {"value":8}',(1,1,1)),
        'remainder_equal':(b'ge:bool = compare.le(td,candidate)',b'ge:bool = compare.lt(td,candidate)',(3,3,1)),
        'power_mask':(b'fr:u64 = bit.and(fv,fm)',b'fr:u64 = bit.or(fv,fm)',(1,4,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 scalar sector and queue byte arithmetic',
       'comparison_rows':len(rows),'power_of_two_rows':pow2,'non_power_of_two_rows':len(rows)-pow2,
       'shape_refusals':shapes,'domain_refusals':invalid,'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_header_verified':bool(a.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
