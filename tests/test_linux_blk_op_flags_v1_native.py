#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied operation flags, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-op-flags-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_op_flags_v1.hepta'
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
typedef uint32_t blk_opf_t;
#define __force
struct bio {blk_opf_t bi_opf;};
"""+functions+b"""
_Static_assert((REQ_FUA|REQ_PREFLUSH)==393216,"flush flags drift");
_Static_assert((REQ_SYNC|REQ_FUA|REQ_PREFLUSH)==395264,"sync flags drift");
void original(uint32_t op,uint64_t *out) {
    struct bio b={op};
    out[0]=bio_op(&b);
    out[1]=op_is_write(op);
    out[2]=op_is_flush(op);
    out[3]=op_is_sync(op);
    out[4]=op_is_discard(op);
    out[5]=op_is_zone_mgmt((enum req_op)op);
    out[6]=op_stat_group((enum req_op)op);
    out[7]=blk_op_is_passthrough(op);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint32,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*8)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_op_flags_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(v):
    op=v%256
    write=v%2
    flush=bool(v&(3<<17))
    sync=op==0 or bool(v&((3<<17)|(1<<11)))
    return op,write,int(flush),int(sync),int(op==3),int(op in {11,13,15,17,19}),2 if op==3 else write,int(op in {34,35})
def call(f,row,il=8,ol=64,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+64:]==orig_o[off+64:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<8Q',now[off:off+64])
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
        for sync in (0,1<<11):
            for fua in (0,1<<17):
                for flush in (0,1<<18):
                    for other in (0,1<<31,U32&~(255|395264)):
                        rows.append((op|sync|fua|flush|other,))
    rng=random.Random(0x0F1A6)
    for k in range(10000):rows.append((rng.randrange(1<<32),))
    d=H.sha256();flush_rows=0;sync_read=0;zone_rows=0;pass_rows=0
    for k,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<9Q',*row,*result))
        flush_rows+=result[2];sync_read+=int(result[0]==0 and result[3]);zone_rows+=result[5];pass_rows+=result[7]
    assert all(v>0 for v in (flush_rows,sync_read,zone_rows,pass_rows))
    shapes=0
    for row in ((0,),(U32,)):
        for il in (0,1,7,8,9,32):
            for ol in (0,1,63,64,65,96):
                if (il,ol)!=(8,64):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[(1<<32,),(U64,)]
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'flush_mask':(b'flushmask:u64 = const() {"value":393216}',b'flushmask:u64 = const() {"value":131072}',(1<<18,)),
        'sync_read':(b'sync:bool = bool.or(isread,syncbit)',b'sync:bool = bool.and(isread,syncbit)',(0,)),
        'zone_open':(b'zopen:u64 = const() {"value":11}',b'zopen:u64 = const() {"value":12}',(11,)),
        'stat_discard':(b'stat_discard:u64 = const() {"value":2}',b'stat_discard:u64 = const() {"value":3}',(3,)),
        'passthrough':(b'drv_out:u64 = const() {"value":35}',b'drv_out:u64 = const() {"value":36}',(35,))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied operation-bit classifiers and statistics group values',
       'comparison_rows':len(rows),'flush_rows':flush_rows,'sync_read_rows':sync_read,'zone_management_rows':zone_rows,'passthrough_rows':pass_rows,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
