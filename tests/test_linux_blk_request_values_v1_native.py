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
LOCK = ROOT / 'compatibility/native-linux-blk-request-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_request_values_v1.hepta'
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
typedef uint64_t sector_t;
typedef uint32_t blk_opf_t;
#define __force
#define SECTOR_SHIFT 9
struct bio {blk_opf_t bi_opf;struct {sector_t bi_sector;} bi_iter;};
struct queue_limits {unsigned int physical_block_size,logical_block_size,max_sectors,max_write_zeroes_sectors,atomic_write_max_sectors,chunk_sectors,atomic_write_boundary_sectors;};
#define unlikely(x) (x)
#define is_power_of_2(n) ((n)!=0 && ((n)&((n)-1))==0)
#define sector_div(n,base) ((unsigned int)((n)%(base)))
#define min(a,b) ((a)<(b)?(a):(b))
"""+functions+b"""
_Static_assert(REQ_ATOMIC==134217728,"REQ_ATOMIC drift");
_Static_assert(REQ_OP_WRITE_ZEROES==9,"REQ_OP_WRITE_ZEROES drift");
_Static_assert(REQ_OP_MASK==255,"REQ_OP_MASK drift");
void original(uint64_t sector,unsigned int p,unsigned int l,unsigned int op,unsigned int m,unsigned int z,unsigned int a,unsigned int c,unsigned int b,uint64_t *out) {
    struct queue_limits lim={p,l,m,z,a,c,b};
    struct bio bio={op,{sector}};
    out[0]=blk_boundary_sectors(&lim,(bool)(op & REQ_ATOMIC));
    out[1]=get_max_io_size(&bio,&lim);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64]+[C.c_uint32]*8+[C.POINTER(C.c_uint64)]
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
    f=C.CDLL(str(so)).native_linux_blk_request_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,p,l,opf,m,z,a,c,b):
    is_atomic=bool(opf&134217728)
    boundary=b if is_atomic and b else c
    maxs=z if opf&255==9 else a if is_atomic else m
    if boundary:
        maxs=min(maxs,boundary-(s%boundary))
    psec=p//512;lsec=l//512
    start=s%psec
    end=((start+maxs)&U32)//psec*psec
    return boundary,end-start if end>start else maxs//lsec*lsec
def call(f,row,il=72,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<9Q',*row)+b'\x61'*64)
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
    rows=[]
    ops=[0,1,9,134217728,134217729,134217737,0xffffffff,0x80000009]
    sizes=[(512,512),(4096,512),(4096,4096),(1<<31,1<<30)]
    vals=[0,1,7,8,9,511,512,U32-1,U32]
    for p,l in sizes:
        for s in (0,1,7,8,9,U32-1,U32,1<<32,1<<63,U64):
            for opval in ops:
                for m in vals:
                    for c,b in ((0,0),(3,0),(8,0),(0,7),(9,3),(U32,U32-1)):
                        rows.append((s,p,l,opval,m,(m+1)&U32,(m-1)&U32,c,b))
    rng=random.Random(0xC011)
    for k in range(12000):
        l=1<<rng.randrange(9,32);p=1<<rng.randrange(l.bit_length()-1,32)
        rows.append((rng.randrange(1<<64),p,l,rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.choice([0,rng.randrange(1<<32)]),rng.choice([0,rng.randrange(1<<32)])))
    d=H.sha256();wraps=0;fallback=0;atomic_boundary=0;zero_priority=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<11Q',*row,*expected))
        s,p,l,opf,m,z,a,c,b=row
        ab=bool(opf&134217728);iszero=opf&255==9
        bm=b if ab and b else c
        maxs=z if iszero else a if ab else m
        if bm:maxs=min(maxs,bm-s%bm)
        start=s%(p//512);end=((start+maxs)&U32)//(p//512)*(p//512)
        wraps+=int(start+maxs>U32)
        fallback+=int(end<=start)
        atomic_boundary+=int(ab and b!=0)
        zero_priority+=int(ab and iszero)
    assert all(v>0 for v in (wraps,fallback,atomic_boundary,zero_priority))
    shapes=0
    base=(0,4096,512,0,8,9,10,0,0)
    for row in (base,(U64,512,512,U32,U32,U32,U32,U32,U32)):
        for il in (0,1,71,72,73,96):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(72,16):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j in range(1,9):
        for val in (1<<32,U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for p,l in ((0,512),(512,0),(511,512),(1000,512),(4096,1000),(512,4096)):
        row=list(base);row[1:3]=p,l;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):
        assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'zeroes_priority':(b'maxs:u64 = call(is_zeroes,sz,regular_or_atomic)',b'maxs:u64 = call(atomic,sa,sm)',(0,512,512,134217737,8,9,10,0,0)),
        'atomic_boundary':(b'bb:u64 = call(use_ab,sb,sc)',b'bb:u64 = call(use_ab,sc,sb)',(0,512,512,134217729,8,9,10,3,7)),
        'boundary_cap':(b'short:u64 = call(choose_left,left,bm)',b'short:u64 = call(choose_left,bm,left)',(0,512,512,0,8,0,0,3,0)),
        'physical_endpoint_wrap':(b'pn:u64 = bit.xor(pmask,u32mask)',b'pn:u64 = bit.xor(pmask,one)',(1,4096,512,0,8,0,0,0,0)),
        'logical_fallback':(b'final:u64 = call(greater,physically_aligned,logically_aligned)',b'final:u64 = call(greater,logically_aligned,physically_aligned)',(1,4096,512,0,1,0,0,0,0))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 scalar request-size geometry chain',
       'comparison_rows':len(rows),'unsigned_endpoint_wrap_rows':wraps,'logical_alignment_fallback_rows':fallback,'atomic_boundary_selection_rows':atomic_boundary,'zeroes_over_atomic_priority_rows':zero_priority,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
