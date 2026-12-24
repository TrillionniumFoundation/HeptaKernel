#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied scalar stack limits, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-stack-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_stack_values_v1.hepta'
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
        items={}
        for name,want in lock['upstream'].items():
            raw=(original/Path(name).name).read_bytes()
            assert ident(raw)==want
            items[name]=raw
        extracts=[]
        for f,sig,term,include in lock['extraction_rules']:
            raw=items[f];start=raw.index(sig.encode());end=raw.index(term.encode(),start)
            if include:end+=len(term.encode())
            extracts.append(raw[start:end])
        assert b'\n\n'.join(extracts)+b'\n'==data
    return data
def oracle(build,functions,opt):
    code=b"""
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
typedef uint64_t sector_t;
typedef uint32_t blk_features_t;
#define __force
#define __must_check_overflow(x) (x)
#define min(a,b) ((a)<(b)?(a):(b))
#define max(a,b) ((a)>(b)?(a):(b))
struct queue_limits {unsigned int chunk_sectors,atomic_write_hw_max,atomic_write_hw_unit_min,atomic_write_hw_unit_max,atomic_write_hw_boundary;blk_features_t features;};
"""+functions+b"""
void original(uint64_t s,unsigned int tc,unsigned int tm,unsigned int tmin,unsigned int tmax,unsigned int tb,unsigned int bm,unsigned int bmin,unsigned int bmax,unsigned int bb,unsigned int feature,uint64_t *out) {
    struct queue_limits t={tc,tm,tmin,tmax,tb,0},b={0,bm,bmin,bmax,bb,feature?BLK_FEAT_ATOMIC_WRITES:0};
    blk_stack_atomic_writes_limits(&t,&b,s);
    out[0]=t.atomic_write_hw_max;
    out[1]=t.atomic_write_hw_unit_min;
    out[2]=t.atomic_write_hw_unit_max;
    out[3]=t.atomic_write_hw_boundary;
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-type-limits','-Wno-sign-compare','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64]+[C.c_uint32]*10+[C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*4)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_stack_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,tc,tm,tmin,tmax,tb,bm,bmin,bmax,bb,feature):
    if not feature or not bmin or s&(((max(bmin,bb)//512)-1)&U64):return (0,0,0,0)
    if tm==U32:
        bsecs=bb//512
        if tc and bsecs and max(tc,bsecs)%min(tc,bsecs):return (0,0,0,0)
        tm,tmin,tmax,tb=bm,bmin,bmax,bb
    else:
        if tb!=bb or tmin>bmax or tmax<bmin:return (0,0,0,0)
        tm,tmin,tmax=min(tm,bm),max(tmin,bmin),min(tmax,bmax)
    if tc:
        chunk_bytes=tc if tc*512>U32 else tc*512
        # Independently determine lowest set bit by integer divisibility.
        factor=1
        while chunk_bytes%(factor*2)==0:factor*=2
        tmax=min(tmax,factor);tmin=min(tmin,tmax);tm=min(tm,chunk_bytes)
    return tm,tmin,tmax,tb
def call(f,row,il=88,ol=32,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<11Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+32:]==orig_o[off+32:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<4Q',now[off:off+32])
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path)
    args=p.parse_args();build=args.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(args.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');_,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    rows=[]
    # Deliberately cover head and tail success and rejection independently
    # instead of relying on mostly misaligned random inputs.
    for tc in (0,1,3,7,8,9,16,1023,8388607,8388608,8388609,U32):
        for bb in (0,1,511,512,1024,4096,65536,U32):
            for start in (0,1,2,7,8,9,U64):
                for feature in (0,1):
                    for bmin,bmax in ((0,0),(1,1),(512,4096),(4096,512),(65536,U32)):
                        for tm,tmin,tmax,tb in ((U32,0,0,0),(65536,512,4096,bb),(65536,512,4096,0)):
                            rows.append((start,tc,tm,tmin,tmax,tb,65536,bmin,bmax,bb,feature))
    rng=random.Random(0x57AC)
    for k in range(12000):
        tc=rng.randrange(1<<32);bb=rng.randrange(1<<32)
        rows.append((0 if k%3 else rng.randrange(1<<64),tc,U32 if k%2 else rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),bb,rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),bb,1))
    d=H.sha256();head_ok=0;tail_ok=0;unsupported=0;overflow=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<15Q',*row,*expected))
        if expected==(0,0,0,0):unsupported+=1
        else:
            if row[2]==U32:head_ok+=1
            else:tail_ok+=1
            overflow+=int(row[1]*512>U32)
    assert all(v>0 for v in (head_ok,tail_ok,unsupported,overflow))
    shapes=0
    base=(0,8,U32,0,0,0,65536,512,4096,4096,1)
    for row in (base,(0,U32,U32,0,0,0,65536,512,4096,0,1)):
        for il in (0,1,87,88,89,100):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(88,32):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j in range(1,11):
        for val in (1<<(1 if j==10 else 32),U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'alignment':(b'aligned:bool = compare.eq(offset,zero)',b'aligned:bool = compare.ne(offset,zero)',base),
        'head_sentinel':(b'first:bool = compare.eq(rm,sentinel)',b'first:bool = compare.ne(rm,sentinel)',base),
        'tail_boundary':(b'boundary_same:bool = compare.eq(tb0,t_bb)',b'boundary_same:bool = compare.ne(tb0,t_bb)',(0,8,65536,512,4096,4096,65536,512,4096,4096,1)),
        'chunk_overflow':(b'overflow:bool = compare.lt(max_sectors,qc)',b'overflow:bool = compare.lt(qc,max_sectors)',(0,8388609,U32,0,0,0,65536,512,4096,0,1)),
        'factor':(b'factor:u64 = bit.and(ec,neg)',b'factor:u64 = bit.or(ec,neg)',(0,3,U32,0,0,0,65536,512,4096,0,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied scalar stack-limit arithmetic',
       'comparison_rows':len(rows),'nonzero_head_rows':head_ok,'nonzero_tail_rows':tail_ok,'original_zero_output_rows':unsupported,'chunk_shift_overflow_rows':overflow,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
