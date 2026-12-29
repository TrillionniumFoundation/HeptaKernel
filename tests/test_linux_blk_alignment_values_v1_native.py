#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux block alignment, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-alignment-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_alignment_values_v1.hepta'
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
        assert ident(raw)==lock['upstream']['block/blk-settings.c']
        extracts=[]
        for sig in lock['source_signatures']:
            start=raw.index(sig.encode());end=raw.index(b'\n}',start)+2
            extracts.append(raw[start:end])
        assert b'\n\n'.join(extracts)+b'\n'==data
    return data
def oracle(build,functions,opt):
    code=b"""
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t sector_t;
struct queue_limits {unsigned int physical_block_size,io_min,alignment_offset,max_discard_sectors,discard_granularity,discard_alignment;};
#define SECTOR_SHIFT 9
#define max(a,b) ((a)>(b)?(a):(b))
#define sector_div(n,base) ((unsigned int)((n)%(base)))
"""+functions+b"""
void original(uint64_t sector,unsigned int p,unsigned int i,unsigned int a,unsigned int dm,unsigned int dg,unsigned int da,uint64_t *out) {
    struct queue_limits q={p,i,a,dm,dg,da};
    out[0]=(uint32_t)queue_limit_alignment_offset(&q,sector);
    out[1]=queue_limit_discard_alignment(&q,sector);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64]+[C.c_uint32]*6+[C.POINTER(C.c_uint64)]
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
    f=C.CDLL(str(so)).native_linux_blk_alignment_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,p,i,a,dm,dg,da):
    g=max(p,i)
    regular=((g+a-512*(s%(g//512))) & U32)%g
    discard=0 if dm==0 else 512*((dg//512+da//512-s%(dg//512))%(dg//512))
    return regular,discard
def call(f,row,il=56,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<7Q',*row)+b'\x61'*64)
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
    args=p.parse_args();build=args.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(args.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');_,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    maxima=[512,513,1024,1536,4096,4097,65535,1<<31,(1<<31)+1,U32]
    offsets=[0,1,511,512,U32-1,U32]
    rows=[]
    for g in maxima:
        for sector in (0,1,g//512-1,g//512,g//512+1,(1<<32)-1,1<<32,(1<<63)-1,1<<63,U64):
            for a in offsets:
                for p,i in ((g,0),(1,g),(g,g)):
                    for dm,dg,da in ((0,0,0),(1,g,a),(U32,U32,a)):
                        rows.append((sector,p,i,a,dm,dg,da))
    rng=random.Random(0xA110)
    for k in range(15000):
        p=rng.randrange(1<<32);i=rng.randrange(512,1<<32)
        if k%2:p,i=i,p
        dm=rng.choice([0,1,U32,rng.randrange(1<<32)])
        dg=rng.randrange(512,1<<32) if dm else rng.randrange(1<<32)
        rows.append((rng.randrange(1<<64),p,i,rng.randrange(1<<32),dm,dg,rng.randrange(1<<32)))
    d=H.sha256();wraps=0;disabled=0;negative=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<9Q',*row,*expected))
        s,p,i,a,dm,dg,da=row;g=max(p,i)
        wraps+=int(g+a-512*(s%(g//512))>U32)
        disabled+=int(dm==0)
        negative+=int(expected[0]>=1<<31)
    assert wraps>0 and disabled>0 and negative>0
    shapes=0
    for row in [(0,512,0,0,0,0,0),(U64,U32,U32,U32,U32,U32,U32)]:
        for il in (0,1,55,56,57,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(56,16):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    base=(0,512,512,0,1,512,0)
    for j in range(1,7):
        for value in (1<<32,U64):
            row=list(base);row[j]=value;invalid.append(tuple(row))
    invalid += [(0,0,0,0,0,0,0),(0,511,1,0,0,0,0),(0,512,0,0,1,0,0),(0,512,0,0,1,511,0)]
    for idx,row in enumerate(invalid):
        assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'wrap32':(b'wrap32:u64 = bit.and(full,mask)',b'wrap32:u64 = bit.or(full,mask)',(0,4096,0,1,0,0,0)),
        'max_orientation':(b'less:bool = compare.lt(lp,li)',b'less:bool = compare.lt(li,lp)',(0,4096,512,1024,0,0,0)),
        'alignment_subtract':(b'full:u64 = int.sub.wrap(with_offset,bytes)',b'full:u64 = int.add.wrap(with_offset,bytes)',(1,4096,0,0,0,0,0)),
        'discard_shift':(b'byte_value:u64 = int.shl.checked(r,shift)',b'byte_value:u64 = int.shr.checked(r,shift)',(1,4096,0,0,1,4096,0)),
        'discard_orientation':(b'diff:u64 = int.sub.wrap(sum,off)',b'diff:u64 = int.add.wrap(sum,off)',(1,4096,0,0,1,4096,0))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 scalar regular and discard alignment',
       'comparison_rows':len(rows),'unsigned_wrap_rows':wraps,'discard_disabled_rows':disabled,'regular_signed_negative_bit_rows':negative,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_source_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
