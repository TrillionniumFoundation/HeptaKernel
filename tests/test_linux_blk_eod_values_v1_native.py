#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied interval arithmetic only; no active block checks or real logs."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-eod-values-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_eod_values_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U32,U64=(1<<32)-1,(1<<64)-1
def sha(raw):return H.sha256(raw).hexdigest()
def ident(raw):return {'bytes':len(raw),'sha256':sha(raw),'git_blob_sha1':H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    data={p:(original/lock.get('source_basenames',{}).get(p,Path(p).name)).read_bytes() for p in lock['upstream']}
    assert all(ident(v)==lock['upstream'][p] for p,v in data.items());parts=[]
    for p,start,end,keep in lock['extraction_rules']:
        raw=data[p];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if keep else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes()
    assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'};return ret
def oracle(b,raw,flags,label):
    code=b"""
#include <stdint.h>
typedef uint64_t u64;
struct block_device {u64 bd_nr_sectors;};
struct bvec_iter {u64 bi_sector;unsigned int bi_size;};
struct bio {struct block_device *bi_bdev;struct bvec_iter bi_iter;};
static unsigned int observed_branch;
#define pr_info_ratelimited(...) (++observed_branch)
"""+raw+b"""
u64 original(u64 start,u64 max,unsigned int size) {
    struct block_device copy = {max};
    struct bio data = {&copy,{start,size}};
    observed_branch=0;
    int ret=bio_check_eod(&data);
    return ((u64)observed_branch<<32)|(uint32_t)ret;
}
"""
    c=b/(label+'.c');c.write_bytes(code);so=c.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',c,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32];f.restype=C.c_uint64;return f
def native(b,comp,raw,label):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=raw,env={'PATH':''}));assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_eod_values_v1;f.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32];f.restype=C.c_uint64;return f,obj
def model(s,m,b):
    # Wide Python end avoids wrapping and is independent of C subtract/short-circuit arithmetic.
    n=b//512
    return ((int(m!=0)<<32)|(U32-4)) if n and s+n>m else 0
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','build'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes()
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as tmp:
        b=Path(tmp);raw=validate(a.original);cs=[oracle(b,raw,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        f,x=native(b,comp,source,'a');g,y=native(b,comp,source,'b');assert x.read_bytes()==y.read_bytes()
        rows=[];sizes=sorted({0,1,510,511,512,513,1023,1024,U32,*[v for i in range(9,32) for v in ((1<<i)-1,1<<i,(1<<i)+1)]})
        for size in sizes:
            count=size//512
            caps=sorted({0,1,2,511,512,U32,U32+1,U64-1,U64,max(0,count-1),count,count+1})
            for cap in caps:
                for start in sorted({0,1,2,U32,U32+1,U64-1,U64,cap,max(0,cap-1),min(U64,cap+1),max(0,cap-count-1),max(0,cap-count),min(U64,max(0,cap-count+1))}):rows.append((start,cap,size))
        rng=random.Random(0xE0D)
        for i in range(32000):
            size=rng.randrange(1<<32);n=size//512;cap=rng.randrange(1<<64)
            if i%4==0:start=min(U64,max(0,cap-n+i%3-1))
            elif i%4==1:start=U64-rng.randrange(1<<22)
            elif i%4==2:start=rng.randrange(1<<64);cap=rng.randrange(1<<24)
            else:start=rng.randrange(1<<64)
            rows.append((start,cap,size))
        d=H.sha256();stats={'empty':0,'too_many':0,'boundary_exact':0,'crossing':0,'wide_end_above_u64':0,'error_no_branch':0,'error_observed_branch':0,'success':0}
        for row in rows:
            expected=model(*row);assert all(c(*row)==expected for c in (*cs,f,g)),row
            s,m,bv=row;n=bv//512
            stats['empty']+=n==0;stats['too_many']+=n>m;stats['boundary_exact']+=n!=0 and s+n==m;stats['crossing']+=n!=0 and s+n==m+1
            stats['wide_end_above_u64']+=s+n>U64;stats['error_no_branch']+=expected==U32-4;stats['error_observed_branch']+=expected==(1<<32)|(U32-4);stats['success']+=expected==0
            d.update(struct.pack('<4Q',*row,expected))
        assert all(stats.values()),stats
        mutations=[('empty',b'compare.eq(sectors,zero)',b'compare.ne(sectors,zero)',(U64,0,0)),('too_many',b'compare.lt(bm,bn)',b'compare.lt(bn,bm)',(0,1,1024)),('exact_boundary',b'compare.lt(room,rs)',b'compare.le(room,rs)',(2,4,1024)),('wrong_error',b'{"value":4294967291}',b'{"value":4294967290}',(0,0,512)),('wrong_branch',b'{"value":8589934587}',b'{"value":4294967291}',(4,4,512))]
        for label,needle,replacement,witness in mutations:
            assert source.count(needle)==1;bad,_=native(b,comp,source.replace(needle,replacement),'bad-'+label);assert bad(*witness)!=model(*witness)
        receipt={'status':'PASS','scope':'explicit copied interval arithmetic and observed diagnostic branch, no real validation or device access','comparison_rows':len(rows),**stats,'compiler_sha256':PIN,'source_sha256':sha(source),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'native_cold_objects_identical':True,'original_profiles':['O0','O2','O2-UBSan'],'compiled_semantic_mutants_detected':[m[0] for m in mutations],'transcript_sha256':d.hexdigest(),'actual_logs_emitted':0,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
