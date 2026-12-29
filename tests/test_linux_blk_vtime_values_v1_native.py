#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied virtual-time cost, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-vtime-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_vtime_values_v1.hepta'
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
    shift,page,threshold,oenum,rest=functions.split(b'\n\n',4)
    code=b"""
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef uint64_t sector_t;
typedef uint32_t blk_opf_t;
#define __force
#define max_t(t,a,b) ((t)(a)>(t)(b)?(t)(a):(t)(b))
"""+shift+b"""
enum {
"""+page+b"\n"+threshold+b"""
};
"""+oenum+b"""
struct ioc_params {u64 lcoefs[NR_LCOEFS];};
struct ioc {struct ioc_params params;};
struct ioc_gq {struct ioc *ioc;sector_t cursor;};
struct bio {blk_opf_t bi_opf;struct {sector_t bi_sector;unsigned int bi_size;} bi_iter;};
"""+rest+b"""
void original(uint64_t sector,uint64_t cursor,uint32_t size,uint32_t op,unsigned int merge,uint64_t rp,uint64_t rs,uint64_t rr,uint64_t wp,uint64_t ws,uint64_t wr,uint64_t *out) {
    struct ioc ioc={{{rp,rs,rr,wp,ws,wr}}};struct ioc_gq g={&ioc,cursor};struct bio b={op,{sector,size}};
    *out=calc_vtime_cost(&b,&g,(bool)merge);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64]*2+[C.c_uint32]*3+[C.c_uint64]*6+[C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*1)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_vtime_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,c,size,opf,merge,rp,rs,rr,wp,ws,wr):
    op=opf%256
    if not size or op not in (0,1):return (0,)
    page,seq,rand=(rp,rs,rr) if op==0 else (wp,ws,wr)
    pages=max(1,size//4096)
    if c:
        diff=(s-c)&U64
        if diff==1<<63:return None
        magnitude=abs(diff if diff<(1<<63) else diff-(1<<64));seek=magnitude//8
    else:seek=0
    return (((0 if merge else rand if seek>4096 else seq)+pages*page)&U64,)
def call(f,row,il=88,ol=8,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<11Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+8:]==orig_o[off+8:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<Q',now[off:off+8])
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
    cursors=[0,1,8,32768,1<<63,U64]
    deltas=[0,1,7,8,32767,32768,32769,32775,32776,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
    for cursor in cursors:
        for delta in deltas:
            for size in (0,1,511,512,4095,4096,4097,U32):
                for op in (0,1,9,0x80000001):
                    for merge in (0,1):
                        for coefs in ((1,2,3,4,5,6),(U64,U64-1,U64,0,1,0)):
                            rows.append(((cursor+delta)&U64,cursor,size,op,merge,*coefs))
    rng=random.Random(0x717E)
    for _ in range(15000):
        rows.append((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(2),*[rng.randrange(1<<64) for _ in range(6)]))
    d=H.sha256();valid_rows=0;undefined=0;negative_diff=0;random_rows=0;merge_rows=0
    for k,row in enumerate(rows):
        result=model(*row)
        if result is None:
            assert call(f,row,skew=k%8)==(ERR,None);undefined+=1;continue
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<12Q',*row,*result));valid_rows+=1
        s0,c,size,opf,merge,*_=row
        if size and opf%256 in (0,1):
            diff=(s0-c)&U64
            negative_diff+=int(c!=0 and diff>=1<<63)
            mag=abs(diff if diff<1<<63 else diff-(1<<64))
            random_rows+=int(c!=0 and mag//8>4096 and not merge)
            merge_rows+=merge
    assert all(v>0 for v in (undefined,negative_diff,random_rows,merge_rows))
    # Undefined diff is intentionally not evaluated for empty or non-RW.
    for row in (((1+(1<<63))&U64,1,0,0,0,1,2,3,4,5,6),((1+(1<<63))&U64,1,512,9,0,1,2,3,4,5,6)):
        assert call(f,row)==(0,model(*row))
    shapes=0
    base=(0,1,512,0,0,1,2,3,4,5,6)
    for row in (base,(0,0,0,0,0,0,0,0,0,0,0)):
        for il in (0,1,87,88,89,112):
            for ol in (0,1,7,8,9,32):
                if (il,ol)!=(88,8):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j,vals in ((2,(1<<32,U64)),(3,(1<<32,U64)),(4,(2,U64))):
        for v in vals:
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'page_floor':(b'pages:u64 = call(low,one1,raw_pages)',b'pages:u64 = call(low,raw_pages,one1)',base),
        'seek_sign':(b'mag:u64 = call(negative,negated,ad)',b'mag:u64 = call(negative,ad,negated)',base),
        'random_threshold':(b'random:bool = compare.lt(threshold,pseek)',b'random:bool = compare.le(threshold,pseek)',(32769,1,512,0,0,1,2,3,4,5,6)),
        'merge_skip':(b'adjusted:u64 = call(merged,z2,base)',b'adjusted:u64 = call(merged,base,z2)',base),
        'page_product':(b'page_cost:u64 = int.mul.wrap(pp,pc)',b'page_cost:u64 = int.add.wrap(pp,pc)',base)}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied virtual-time cost and modular seek arithmetic',
       'comparison_rows':valid_rows,'undefined_signed_min_refusals':undefined,'negative_modular_diff_rows':negative_diff,'random_seek_rows':random_rows,'merge_skip_rows':merge_rows,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
