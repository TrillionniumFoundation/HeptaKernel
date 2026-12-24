#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied latency statistics observations only; no actual queue or latency control."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-iolatency-observations-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_iolatency_observations_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U32=(1<<32)-1
ERR=(1<<64)-22
U64=(1<<64)-1
PROV='native_linux_div64_u64_scalar_v1'
PSHA='7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103'
OSHA='2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    f=lock['fixture'];data=(ROOT/f['path']).read_bytes();assert ident(data)=={k:v for k,v in f.items() if k!='path'}
    items={}
    for name,want in lock['upstream'].items():
        raw=(original/Path(name).name).read_bytes()
        assert ident(raw)==want;items[name]=raw
    parts=[]
    for name,start,end,include in lock['extraction_rules']:
        b=items[name];i=b.index(start.encode());j=b.index(end.encode(),i);parts.append(b[i:j+len(end.encode()) if include else j])
    assert b'\n\n'.join(parts)+b'\n'==data
    return data
def oracle(build,functions,flags,label):
    prefix,body=functions.split(b'static inline bool latency_sum_ok(',1)
    code=b"""
#include <stdint.h>
#include <stdbool.h>
typedef uint32_t u32;
typedef uint64_t u64;
_Static_assert(sizeof(unsigned long)==8,"LP64");
#define __ID(a,b) a##b
#define __ID2(a,b) __ID(a,b)
#define __UNIQUE_ID(a) __ID2(a,__COUNTER__)
#define __types_ok(x,y) __builtin_types_compatible_p(typeof(x),typeof(y))
#define BUILD_BUG_ON_MSG(cond,msg) ((void)sizeof(cond))
"""+prefix+b"""
struct iolatency_grp {bool ssd;u64 min_lat_nsec;};
static inline bool latency_sum_ok("""+body+b"""
void original(unsigned int ssd,u64 total,u64 missed,u64 mean,u32 samples,u64 target,u64 qd,unsigned int up,u64 *out) {
  struct iolatency_grp grp={!!ssd,target};struct latency_stat stat={0};
  if(ssd){stat.ps.total=total;stat.ps.missed=missed;}
  else {stat.rqs.mean=mean;stat.rqs.nr_samples=samples;}
  out[0]=latency_sum_ok(&grp,&stat);out[1]=latency_stat_samples(&grp,&stat);out[2]=scale_amount(qd,!!up);
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-std=gnu2x','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint64,C.c_uint32,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*3)();f(*row,out);return tuple(out)
def native(build,compiler,source,label,provider,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',PROV]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(PROV)==1
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*( [provider,obj] if reverse else [obj,provider] )])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_iolatency_observations_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=64,ol=24,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<8Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+24:]==oo[off+24:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<3Q',now[off:off+24])
def model(ssd,total,missed,mean,samples,target,qd,up):
    ok=int(missed<max(total//10,1)) if ssd else int(mean<=target)
    return ok,total if ssd else samples,max(qd>>(4 if up else 2),1)
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original','provider'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();provider_source=a.provider.read_bytes();assert sha(provider_source)==PSHA
    po=build/'provider.o';po2=build/'provider2.o'
    for path in (po,po2):path.write_bytes(run([comp],input=provider_source,env={'PATH':''}))
    assert po.read_bytes()==po2.read_bytes() and sha(po.read_bytes())==OSHA
    f,obj=native(build,comp,source,'cold-a',po);g,obj2=native(build,comp,source,'cold-b',po2,True)
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    ext=(0,1,2,9,10,11,19,20,21,100,U64)
    rows=[(ssd,total,missed,mean,U32,target,qd,up) for ssd in (0,1) for total in ext for missed in (0,1,2,3,U64) for mean,target in ((0,0),(1,0),(1,1),(U64,1)) for qd in (0,1,3,4,15,16,U64) for up in (0,1)]
    rng=random.Random(0x10A);rows.extend((rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(2)) for _ in range(16000))
    d=H.sha256();stats={k:0 for k in ('ssd_selected','ssd_min_threshold','strict_percentile_equality','rotational_mean_equality','minimum_scale','up_scale','large_sample_count')}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<11Q',*row,*result))
        ssd,total,miss,mean,samples,target,qd,up=row
        stats['ssd_selected']+=ssd;stats['ssd_min_threshold']+=ssd and total<10
        stats['strict_percentile_equality']+=ssd and miss==max(total//10,1)
        stats['rotational_mean_equality']+=not ssd and mean==target
        stats['minimum_scale']+=result[2]==1;stats['up_scale']+=up
        stats['large_sample_count']+=result[1]>U32
    assert all(stats.values()),stats
    base=(1,20,2,1,2,1,64,1);shapes=0
    for row in (base,(0,0,0,U64,U32,U64,U64,0)):
        for il in (0,1,63,64,65,80):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(64,24):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j,values in ((0,(2,U64)),(4,(1<<32,U64)),(7,(2,U64))):
        for val in values:
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'percentile_strict':(b'compare.lt(pm,threshold)',b'compare.le(pm,threshold)',base),
      'threshold_min':(b'call(small,one,raw)',b'call(small,raw,one)',(1,0,0,0,0,0,1,0)),
      'average_inclusive':(b'compare.le(am,al)',b'compare.lt(am,al)',(0,0,0,1,1,1,64,0)),
      'scale_direction':(b'call(yes,four,two)',b'call(yes,two,four)',base),
      'scale_min':(b'call(low,one,value)',b'call(low,value,one)',(0,0,0,0,0,0,0,0))}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name,po)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/'missing.so',obj],capture_output=True)
    assert miss.returncode!=0 and PROV.encode() in miss.stderr
    old=b'q:u64 = int.div.checked(n,d)';assert provider_source.count(old)>=1
    bad=build/'bad-math-provider.o';bad.write_bytes(run([comp],input=provider_source.replace(old,b'q:u64 = int.add.wrap(n,d)',1),env={'PATH':''}))
    wrong,_=native(build,comp,source,'wrong-provider',bad);assert call(wrong,base)!=(0,model(*base))
    bypass=(0,20,2,1,2,1,64,1);assert call(wrong,bypass)==(0,model(*bypass))
    type_bad=source.replace(b'(u64,u64) -> (u64)',b'(u64,u32) -> (u64)',1)
    refuse=S.run([comp],input=type_bad,env={'PATH':''},capture_output=True)
    assert refuse.returncode!=0 and not refuse.stdout
    receipt={'status':'PASS','scope':'copied LP64 latency stat and scale amount observations only','comparison_rows':len(rows),**stats,
      'provider_source_sha256':PSHA,'provider_object_sha256':OSHA,'provider_repository_commit':'295ae1c1adec44decc355b1ed949c70a980ae798','provider_git_blob':'cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61','direct_relocations':1,'typed_mismatch_refused':True,'missing_provider_link_refused':True,'wrong_provider_numeric_detected':True,'wrong_provider_nondispatch_bypass_verified':True,'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
