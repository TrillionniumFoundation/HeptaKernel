#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied request fields, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-req-fields-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_req_fields_v1.hepta'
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
typedef uint32_t req_flags_t;
#define __force
#define max_t(t,a,b) ((t)(a)>(t)(b)?(t)(a):(t)(b))
struct request {sector_t __sector;unsigned int __data_len;blk_opf_t cmd_flags;req_flags_t rq_flags;struct {unsigned int bv_len;} special_vec;unsigned short nr_phys_segments,stats_sectors;};
"""+functions+b"""
_Static_assert(RQF_SPECIAL_PAYLOAD==4096,"flag drift");
_Static_assert(REQ_OP_MASK==255,"mask drift");
void original(uint64_t sector,unsigned int bytes,unsigned int opf,unsigned int flags,unsigned int special,unsigned short phys,unsigned short stats,uint64_t *out) {
    struct request rq={sector,bytes,opf,flags,{special},phys,stats};
    out[0]=blk_rq_pos(&rq);
    out[1]=blk_rq_bytes(&rq);
    out[2]=req_op(&rq);
    out[3]=blk_rq_sectors(&rq);
    out[4]=blk_rq_has_data(&rq);
    out[5]=blk_rq_payload_bytes(&rq);
    out[6]=blk_rq_nr_phys_segments(&rq);
    out[7]=blk_rq_nr_discard_segments(&rq);
    out[8]=blk_rq_stats_sectors(&rq);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64]+[C.c_uint32]*4+[C.c_uint16]*2+[C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*9)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_req_fields_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,b,opf,flags,sp,phys,stats):
    op=opf%256
    special=bool(flags&4096)
    return s,b,op,b//512,int(b!=0 and op not in {3,5,9}),sp if special else b,1 if special else phys,max(1,phys),stats
def call(f,row,il=56,ol=72,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<7Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+72:]==orig_o[off+72:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<9Q',now[off:off+72])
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
    for op in range(256):
        for b in (0,1,511,512,513,U32):
            for flags in (0,4095,4096,4097,U32):
                for phys in (0,1,2,65535):
                    rows.append((U64,b,op|0x80000000,flags,(b+1)&U32,phys,(phys+1)&65535))
    rng=random.Random(0x2F1E1D)
    for k in range(10000):
        rows.append((rng.randrange(1<<64),*[rng.randrange(1<<32) for _ in range(4)],rng.randrange(1<<16),rng.randrange(1<<16)))
    d=H.sha256();special_rows=0;dataless_rows=0;zero_phys=0
    for k,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<16Q',*row,*result))
        special_rows+=int(bool(row[3]&4096))
        dataless_rows+=int(row[1]!=0 and row[2]%256 in {3,5,9})
        zero_phys+=int(row[5]==0)
    assert all(v>0 for v in (special_rows,dataless_rows,zero_phys))
    shapes=0
    base=(0,512,0,0,1024,2,1)
    for row in (base,(U64,U32,U32,U32,U32,65535,65535)):
        for il in (0,1,55,56,57,72):
            for ol in (0,1,71,72,73,96):
                if (il,ol)!=(56,72):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j in range(1,7):
        for val in (1<<(16 if j>=5 else 32),U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'op_mask':(b'opmask:u64 = const() {"value":255}',b'opmask:u64 = const() {"value":127}',(0,512,128,0,0,0,0)),
        'dataless_secure':(b'not_secure:bool = compare.ne(op,secure)',b'not_secure:bool = compare.eq(op,secure)',base),
        'payload_flag':(b'pflag:u64 = const() {"value":4096}',b'pflag:u64 = const() {"value":2048}',(0,512,0,4096,1024,2,0)),
        'zero_discard_segments':(b'discard_segments:u64 = call(phys0,one,ephys)',b'discard_segments:u64 = call(phys0,ephys,one)',(0,512,0,0,0,0,0)),
        'sector_shift':(b'nine:u64 = const() {"value":9}',b'nine:u64 = const() {"value":8}',base)}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied request fields and numeric size flags',
       'comparison_rows':len(rows),'special_payload_rows':special_rows,'dataless_nonzero_length_rows':dataless_rows,'zero_phys_segments_rows':zero_phys,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
