#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux block limits, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-limits-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_limits_values_v1.hepta'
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
#define CONFIG_PAGE_SHIFT 12
#define _AC(v,t) v##t
struct queue_limits {unsigned int logical_block_size;};
"""+functions+b"""
_Static_assert(BIO_MAX_SIZE==4294967295U,"BIO size drift");
_Static_assert(PAGE_SIZE==4096UL,"PAGE size profile drift");
void original(unsigned int sectors,unsigned int lbs,unsigned int chunk,unsigned int boundary,uint64_t *out) {
    struct queue_limits lim={lbs};
    out[0]=bio_allowed_max_sectors(&lim);
    out[1]=blk_round_down_sectors(sectors,lbs);
    out[2]=blk_valid_atomic_writes_boundary(chunk,boundary);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint32]*4+[C.POINTER(C.c_uint64)]
    f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*3)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_limits_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,l,c,b):
    return (U32//l*l)//512,max(8,(s//(l//512))*(l//512)),int(not c or not b or max(c,b)%min(c,b)==0)
def call(f,row,il=32,ol=24,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<4Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+24:]==orig_o[off+24:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<3Q',now[off:off+24])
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
    bounds=[0,1,2,3,7,8,9,511,512,513,(1<<31)-1,1<<31,U32]
    for l in (1<<k for k in range(9,32)):
        ls=l//512
        for s in sorted(set([0,1,7,8,9,ls-1,ls,ls+1,U32-1,U32])):
            for c in bounds:
                for b in bounds:
                    rows.append((s,l,c,b))
    rng=random.Random(0xB0AD5)
    for k in range(10000):
        c=rng.randrange(1<<32)
        b=rng.randrange(1<<32) if k%3 else c*rng.randrange(1,5)&U32
        rows.append((rng.randrange(1<<32),1<<rng.randrange(9,32),c,b))
    d=H.sha256();floor_rows=0;zero_rows=0;nondiv=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<7Q',*row,*expected))
        s,l,c,b=row
        floor_rows+=int((s//(l//512))*(l//512)<8)
        zero_rows+=int(c==0 or b==0)
        nondiv+=int(expected[2]==0)
    assert all(v>0 for v in (floor_rows,zero_rows,nondiv))
    shapes=0
    base=(0,512,0,0)
    for row in (base,(U32,1<<31,U32,1)):
        for il in (0,1,31,32,33,64):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(32,24):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j in range(4):
        for val in (1<<32,U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for l in (0,1,511,513,1000):
        row=list(base);row[1]=l;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):
        assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'page_floor':(b'page_sectors:u64 = const() {"value":8}',b'page_sectors:u64 = const() {"value":7}',(0,512,1,1)),
        'bio_cap':(b'lnot:u64 = bit.xor(lmask,m32)',b'lnot:u64 = bit.and(lmask,m32)',(0,512,1,1)),
        'round_mask':(b'snot:u64 = bit.xor(smask,m32)',b'snot:u64 = bit.and(smask,m32)',(31,4096,1,1)),
        'zero_boundary':(b'branch either yes() order(c,b)',b'branch either no() order(c,b)',(1,512,3,0)),
        'divisor_order':(b'bigger:bool = compare.lt(oc,ob)',b'bigger:bool = compare.lt(ob,oc)',(1,512,3,9))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 4KiB page-profile scalar limits arithmetic',
       'comparison_rows':len(rows),'page_floor_rows':floor_rows,'zero_boundary_rows':zero_rows,'nondivisible_rows':nondiv,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
