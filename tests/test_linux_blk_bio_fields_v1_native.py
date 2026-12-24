#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied BIO fields, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-bio-fields-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_bio_fields_v1.hepta'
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
typedef uint32_t blk_opf_t;
#define __force
struct bio_vec {unsigned int bv_len;};
struct bio {blk_opf_t bi_opf;struct {unsigned int bi_size;sector_t bi_sector;} bi_iter;struct bio_vec copied_iovec;};
struct request {struct bio *bio;};
#define bio_iovec(bio) ((bio)->copied_iovec)
"""+functions+b"""
_Static_assert(sizeof(int)==4,"int width");
_Static_assert((-1>>9)==-1,"signed shift profile");
void original(unsigned int present,uint64_t sector,unsigned int size,unsigned int opf,unsigned int iovlen,uint64_t *out) {
    struct bio b={opf,{size,sector},{iovlen}};struct request rq={present?&b:0};
    out[0]=bio_has_data(rq.bio);
    out[1]=present?bio_no_advance_iter(&b):0;
    out[2]=(uint64_t)(int64_t)blk_rq_cur_bytes(&rq);
    out[3]=blk_rq_cur_sectors(&rq);
    out[4]=present?bio_sectors(&b):0;
    out[5]=present?bio_end_sector(&b):0;
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint32,C.c_uint64,C.c_uint32,C.c_uint32,C.c_uint32,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*6)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_bio_fields_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(p,s,b,opf,iov):
    if not p:return (0,)*6
    noadv=opf%256 in {3,5,9}
    data=b!=0 and not noadv
    raw=iov if data else b
    signed=raw if raw<(1<<31) else raw-(1<<32)
    return int(data),int(noadv),signed&U64,(signed//512)&U32,b//512,(s+b//512)&U64
def call(f,row,il=40,ol=48,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<5Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+48:]==orig_o[off+48:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<6Q',now[off:off+48])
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
    values=[0,1,511,512,513,(1<<31)-1,1<<31,(1<<31)+1,U32]
    for op in range(256):
        for b in values:
            for iov in (0,1,512,1<<31,U32):
                for present in (0,1):rows.append((present,U64,b,op|0x80000000,iov))
    rng=random.Random(0xB10F)
    for k in range(10000):
        rows.append((rng.randrange(2),rng.randrange(1<<64),*[rng.randrange(1<<32) for _ in range(3)]))
    d=H.sha256();absent=0;negative=0;endpoint_wrap=0
    for k,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<11Q',*row,*result))
        absent+=int(not row[0])
        negative+=int(result[2]>=1<<63)
        endpoint_wrap+=int(row[0]!=0 and row[1]+row[2]//512>U64)
    assert all(v>0 for v in (absent,negative,endpoint_wrap))
    shapes=0
    base=(1,0,512,0,1024)
    for row in (base,(0,U64,U32,U32,U32)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,47,48,49,64):
                if (il,ol)!=(40,48):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j in (0,2,3,4):
        for val in (1<<(1 if j==0 else 32),U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'no_advance':(b'no_advance:bool = bool.or(qd,zer)',b'no_advance:bool = bool.and(qd,zer)',(1,0,512,9,1024)),
        'iov_selection':(b'curbytes_raw:u64 = call(data,eiov,eb)',b'curbytes_raw:u64 = call(data,eb,eiov)',base),
        'sign_extension_bytes':(b'signed_bytes:u64 = bit.or(nb,upper64)',b'signed_bytes:u64 = bit.and(nb,upper64)',(1,0,U32,9,0)),
        'signed_sector_shift':(b'signed_sectors:u64 = bit.or(nsh,upper32)',b'signed_sectors:u64 = bit.and(nsh,upper32)',(1,0,U32,9,0)),
        'endpoint':(b'end:u64 = int.add.wrap(es,bios)',b'end:u64 = int.sub.wrap(es,bios)',(1,U64,512,0,1024))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied BIO geometry and signed current-byte/sector conversion',
       'comparison_rows':len(rows),'absent_bio_rows':absent,'negative_current_bytes_rows':negative,'endpoint_wrap_rows':endpoint_wrap,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
