#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied request statistics, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-stat-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_stat_values_v1.hepta'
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
typedef uint64_t u64;
typedef uint32_t u32;
#define min(a,b) ((a)<(b)?(a):(b))
#define max(a,b) ((a)>(b)?(a):(b))
"""+functions+b"""
void original(uint64_t mode,uint64_t mean,uint64_t minv,uint64_t maxv,uint32_t count,uint64_t batch,uint64_t srcmean,uint64_t srcmin,uint64_t srcmax,uint32_t srccount,uint64_t srcbatch,uint64_t value,uint64_t *out) {
    struct blk_rq_stat dst={mean,minv,maxv,count,batch},src={srcmean,srcmin,srcmax,srccount,srcbatch};
    if (mode==0)blk_rq_stat_init(&dst);
    else if(mode==1)blk_rq_stat_add(&dst,value);
    else blk_rq_stat_sum(&dst,&src);
    out[0]=dst.mean;out[1]=dst.min;out[2]=dst.max;out[3]=dst.nr_samples;out[4]=dst.batch;
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64]*4+[C.c_uint32]+[C.c_uint64]*4+[C.c_uint32]+[C.c_uint64]*2+[C.POINTER(C.c_uint64)];f.restype=None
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
    f=C.CDLL(str(so)).native_linux_blk_stat_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(mode,mean,minv,maxv,count,batch,srcmean,srcmin,srcmax,srccount,srcbatch,value):
    if mode==0:return 0,U64,0,0,0
    if mode==1:return mean,min(minv,value),max(maxv,value),(count+1)&U32,(batch+value)&U64
    total=(count+srccount)&U32
    if total<=count:return mean,minv,maxv,count,batch
    return ((srcbatch+mean*count)&U64)//total,min(minv,srcmin),max(maxv,srcmax),total,batch
def call(f,row,il=96,ol=40,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<12Q',*row)+b'\x61'*128)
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
    edge=[0,1,2,7,8,511,512,U32-1,U32,1<<32,1<<63,U64-1,U64]
    counts=[0,1,2,7,8,(1<<31)-1,1<<31,U32-1,U32]
    for count in counts:
        for scount in counts:
            for mean in edge:
                for sb in edge:
                    rows.append((2,mean,10,100,count,U64,123,5,101,scount,sb,0))
    for mode in (0,1):
        for count in counts:
            for batch in edge:
                for val in edge:rows.append((mode,123,50,100,count,batch,321,5,101,10,0,val))
    rng=random.Random(0x57A7)
    for _ in range(15000):
        rows.append((rng.randrange(3),*[rng.randrange(1<<64) for _ in range(3)],rng.randrange(1<<32),*[rng.randrange(1<<64) for _ in range(4)],rng.randrange(1<<32),*[rng.randrange(1<<64) for _ in range(2)]))
    d=H.sha256();sum_noop=0;numerator_wrap=0;add_count_wrap=0;add_batch_wrap=0
    for k,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<17Q',*row,*result))
        mode,mean,minv,maxv,count,batch,srcmean,srcmin,srcmax,srccount,srcbatch,value=row
        if mode==2:
            total=(count+srccount)&U32
            sum_noop+=int(total<=count)
            numerator_wrap+=int(total>count and srcbatch+mean*count>U64)
        if mode==1:
            add_count_wrap+=int(count==U32);add_batch_wrap+=int(batch+value>U64)
    assert all(v>0 for v in (sum_noop,numerator_wrap,add_count_wrap,add_batch_wrap))
    # Actual init->add->sum numeric records, preserving source batch and
    # ignored source mean, are passed back through the same entry.
    chain_rows=0
    for k in range(1024):
        state=(123,456,789,42,7);src=(99,1,500,3,751)
        for mode,val in ((0,0),(1,k),(1,2*k),(2,0)):
            row=(mode,*state,*src,val)
            result=model(*row);assert all(cref(c,row)==result for c in cs)
            assert call(f,row)==(0,result);state=result;chain_rows+=1
    shapes=0
    base=(2,7,1,8,5,9,99,0,10,2,12,0)
    for row in (base,(1,0,0,U64,U32,U64,0,0,0,0,0,1)):
        for il in (0,1,95,96,97,128):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(96,40):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j,vals in ((0,(3,U64)),(4,(1<<32,U64)),(9,(1<<32,U64))):
        for v in vals:
            r=list(base);r[j]=v;invalid.append(tuple(r))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'init_min':(b'umax:u64 = const() {"value":18446744073709551615}',b'umax:u64 = const() {"value":0}',(0,*base[1:])),
        'count_wrap_guard':(b'increasing:bool = compare.lt(bcount,total)',b'increasing:bool = compare.le(bcount,total)',(2,7,1,8,1,9,99,0,10,0,12,0)),
        'mean_weight':(b'prod:u64 = int.mul.wrap(mmean,mcount)',b'prod:u64 = int.add.wrap(mmean,mcount)',base),
        'divide_remainder_eq':(b'ge:bool = compare.le(sd,candidate)',b'ge:bool = compare.lt(sd,candidate)',(2,0,0,0,0,0,0,0,0,3,3,0)),
        'batch_wrap':(b'batch_out:u64 = int.add.wrap(abatch,av)',b'batch_out:u64 = int.sub.wrap(abatch,av)',(1,0,0,0,U32,U64,0,0,0,0,0,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied request statistics init/add/merge arithmetic',
       'comparison_rows':len(rows),'sum_noop_rows':sum_noop,'u64_numerator_wrap_rows':numerator_wrap,'u32_add_count_wrap_rows':add_count_wrap,'u64_add_batch_wrap_rows':add_batch_wrap,'actual_chained_stat_calls':chain_rows,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
