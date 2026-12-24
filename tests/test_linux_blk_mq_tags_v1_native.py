#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied unique tags, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-mq-tags-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_mq_tags_v1.hepta'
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
typedef uint16_t u16;
typedef uint32_t u32;
struct blk_mq_hw_ctx {unsigned int queue_num;};
struct request {struct blk_mq_hw_ctx *mq_hctx;int tag;};
"""+functions+b"""
void original(uint32_t q,uint32_t tag,uint32_t packed,uint64_t *out) {
    struct blk_mq_hw_ctx ctx={q};struct request req={&ctx,(int)tag};
    uint32_t result=blk_mq_unique_tag(&req);
    out[0]=result;
    out[1]=blk_mq_unique_tag_to_hwq(packed);
    out[2]=blk_mq_unique_tag_to_tag(packed);
    out[3]=blk_mq_unique_tag_to_hwq(result);
    out[4]=blk_mq_unique_tag_to_tag(result);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint32]*3+[C.POINTER(C.c_uint64)];f.restype=None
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
    f=C.CDLL(str(so)).native_linux_blk_mq_tags_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(q,t,p):
    packed=((q%65536)*65536+t%65536)
    return packed,p//65536,p%65536,packed//65536,packed%65536
def call(f,row,il=24,ol=40,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<3Q',*row)+b'\x61'*64)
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
    edge=[0,1,2,65534,65535,65536,65537,1<<31,(1<<31)-1,(1<<31)+1,U32-1,U32]
    rows=[(q,t,p) for q in edge for t in edge for p in edge]
    rows.extend((k,k<<16,k|((65535-k)<<16)) for k in range(65536))
    rng=random.Random(0x7A6)
    for k in range(10000):rows.append(tuple(rng.randrange(1<<32) for _ in range(3)))
    d=H.sha256();qwrap=0;negative_tag=0
    for k,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<8Q',*row,*result))
        qwrap+=int(row[0]>65535);negative_tag+=int(row[1]>=1<<31)
    assert qwrap>0 and negative_tag>0
    shapes=0
    for row in ((0,0,0),(U32,U32,U32)):
        for il in (0,1,23,24,25,32):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(24,40):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j in range(3):
        for v in (1<<32,U64):
            r=[0,0,0];r[j]=v;invalid.append(tuple(r))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'tag_bits':(b'bits:u64 = const() {"value":16}',b'bits:u64 = const() {"value":15}',(1,0,0)),
        'tag_mask':(b'm16:u64 = const() {"value":65535}',b'm16:u64 = const() {"value":65534}',(0,1,1)),
        'queue_truncation':(b'high32:u64 = bit.and(high,m32a)',b'high32:u64 = bit.or(high,m32a)',(65536,0,0)),
        'packing':(b'packed_out:u64 = bit.or(high32,low)',b'packed_out:u64 = bit.and(high32,low)',(1,1,0)),
        'decode_tag':(b'tagnum:u64 = bit.and(ep,m16)',b'tagnum:u64 = bit.or(ep,m16)',(0,0,0))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied unique-tag numeric pack and unpack',
       'comparison_rows':len(rows),'queue_high_bits_truncated_rows':qwrap,'negative_tag_bit_pattern_rows':negative_tag,'full_16bit_sweep':65536,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
