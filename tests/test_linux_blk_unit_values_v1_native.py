#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux block unit sizes, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-unit-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_unit_values_v1.hepta'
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
#define CONFIG_PAGE_SHIFT 12
#define _AC(v,t) v##t
#define min(a,b) ((a)<(b)?(a):(b))
#define fls_long(n) (64-__builtin_clzl(n))
#define ilog2(n) (fls_long(n)-1)
struct queue_limits {
    unsigned short max_segments;
    unsigned int logical_block_size,max_hw_sectors,atomic_write_hw_max,atomic_write_hw_unit_min,atomic_write_hw_unit_max,atomic_write_hw_boundary;
    unsigned int atomic_write_max_sectors,atomic_write_unit_min,atomic_write_unit_max,atomic_write_boundary_sectors;
};
"""+functions+b"""
_Static_assert(BIO_MAX_VECS==256,"BIO vec limit drift");
_Static_assert(PAGE_SIZE==4096UL,"PAGE profile drift");
void original(unsigned short seg,unsigned int lbs,unsigned int hw,unsigned int am,unsigned int amin,unsigned int amax,unsigned int ab,uint64_t *out) {
    struct queue_limits lim={seg,lbs,hw,am,amin,amax,ab,0,0,0,0};
    out[0]=blk_queue_max_guaranteed_bio(&lim);
    blk_atomic_writes_update_limits(&lim);
    out[1]=lim.atomic_write_max_sectors;
    out[2]=lim.atomic_write_unit_min;
    out[3]=lim.atomic_write_unit_max;
    out[4]=lim.atomic_write_boundary_sectors;
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint16]+[C.c_uint32]*6+[C.POINTER(C.c_uint64)]
    f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*5)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_unit_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(seg,lbs,hw,am,amin,amax,ab):
    n=min(seg,256)
    guaranteed=(min(n,2)*lbs+max(0,n-2)*4096)&U32
    extent=min(guaranteed,(hw*512)&U32)
    if not extent:return None
    u=1<<(extent.bit_length()-1)
    return guaranteed,min(am//512,hw),min(amin,u),min(amax,u),ab//512
def call(f,row,il=56,ol=40,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<7Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+40:]==orig_o[off+40:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<5Q',now[off:off+40])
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
    segs=[0,1,2,3,4,255,256,257,65535]
    sizes=[0,1,511,512,513,4096,65536,1<<31,(1<<31)-1,U32]
    hws=[0,1,2,7,8,4096,(1<<23)-1,1<<23,(1<<23)+1,U32]
    for seg in segs:
        for l in sizes:
            for hw in hws:
                for k in sizes:
                    rows.append((seg,l,hw,k,k,U32,(k+1)&U32))
    rng=random.Random(0xB071)
    for k in range(15000):
        rows.append((rng.randrange(1<<16),*[rng.randrange(1<<32) for _ in range(6)]))
    d=H.sha256();lengthwrap=0;hwwrap=0;zero_refusals=0;valid_rows=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        if expected is None:
            assert call(f,row,skew=idx%8)==(ERR,None),row
            zero_refusals+=1
            continue
        valid_rows+=1
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<12Q',*row,*expected))
        seg,lbs,hw,am,amin,amax,ab=row;n=min(seg,256)
        lengthwrap+=int(min(n,2)*lbs+max(0,n-2)*4096>U32)
        hwwrap+=int(hw*512>U32)
    assert all(v>0 for v in (lengthwrap,hwwrap,zero_refusals))
    shapes=0
    base=(3,4096,8,8192,512,4096,4096)
    for row in (base,(65535,U32,U32,U32,U32,U32,U32)):
        for il in (0,1,55,56,57,72):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(56,40):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j in range(7):
        for val in (1<<(16 if j==0 else 32),U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):
        assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'segment_limit':(b'vec_cap:u64 = const() {"value":256}',b'vec_cap:u64 = const() {"value":255}',(256,512,4096,8192,512,4096,4096)),
        'interior_page':(b'page:u64 = const() {"value":4096}',b'page:u64 = const() {"value":2048}',(3,512,4096,8192,512,4096,4096)),
        'length32_wrap':(b'guarantee32:u64 = bit.and(cl,mask)',b'guarantee32:u64 = bit.or(cl,mask)',(3,512,4096,8192,512,4096,4096)),
        'hw32_wrap':(b'bytes32:u64 = bit.and(bytes64,mask)',b'bytes32:u64 = bit.or(bytes64,mask)',(3,4096,1,8192,4096,4096,4096)),
        'floor_power':(b'power:u64 = int.shl.checked(sp,one1)',b'power:u64 = int.shr.checked(sp,one1)',(3,4096,8,8192,512,4096,4096))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 4KiB page-profile copied scalar unit sizing',
       'comparison_rows':valid_rows,'undefined_zero_extent_refusals':zero_refusals,'u32_length_wrap_rows':lengthwrap,'u32_hw_shift_wrap_rows':hwwrap,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
