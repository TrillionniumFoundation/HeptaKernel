#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied fixed-point average arithmetic only; no actual latency or scheduler state."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-iolatency-average-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_iolatency_average_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U32=(1<<32)-1
ERR=(1<<64)-22
U64=(1<<64)-1
PROV='native_linux_div64_u64_scalar_v1'
PSHA='7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103'
OSHA='2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f'
LOAD='native_linux_sched_calc_load_scalar_lp64_v1'
LSHA='2b12ee23b565fa538c3605c8701beadd54c9f4f71658cc925b74634afdbe1160'
LOSHA='bcedaaa63f33f96f1c3545f254c1f63b7723057836bb6dd3d422b1af69994f98'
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
    prefix,body=functions.split(b'static inline void iolat_update_total_lat_avg(',1)
    code=b"""
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
typedef uint32_t u32;
typedef uint64_t u64;
_Static_assert(sizeof(int)==4 && sizeof(unsigned long)==8,"LP64");
#define __ID(a,b) a##b
#define __ID2(a,b) __ID(a,b)
#define __UNIQUE_ID(a) __ID2(a,__COUNTER__)
"""+prefix+b"""
struct iolatency_grp {bool ssd;u64 cur_win_nsec,lat_avg;};
static inline void iolat_update_total_lat_avg("""+body+b"""
u64 original(unsigned int ssd,u64 window,u64 avg,u64 mean) {
  struct iolatency_grp grp={!!ssd,window,avg};struct latency_stat stat={0};
  stat.rqs.mean=mean;iolat_update_total_lat_avg(&grp,&stat);return grp.lat_avg;
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-std=gnu2x','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_uint64,C.c_uint64,C.c_uint64];f.restype=C.c_uint64
    return f
def cref(f,row):
    return f(*row)
def native(build,compiler,source,label,provider,loadprovider,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert {line.split()[-1] for line in run(['nm','-u',obj]).decode().splitlines()}=={PROV,LOAD}
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==2 and rel.count(PROV)==rel.count(LOAD)==1
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([loadprovider,provider,obj] if reverse else [obj,provider,loadprovider])])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_iolatency_average_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=32,ol=8,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<4Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+8:]==oo[off+8:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<Q',now[off:off+8])[0]
BUCKET=250000000
EXP=(2045,2039,2031,2023,2014)
def detail(window):
    q=window//BUCKET;lo=q&U32
    if lo>=1<<31:return q,None
    return q,min(4,lo)
def model(ssd,window,avg,mean):
    if ssd:return avg
    q,idx=detail(window)
    if idx is None:return None
    exp=EXP[idx]
    new=(avg*exp+mean*(2048-exp))&U64
    if mean>=avg:new=(new+2047)&U64
    return new//2048
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original','provider','load-provider'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();provider_source=a.provider.read_bytes();assert sha(provider_source)==PSHA
    po=build/'provider.o';po2=build/'provider2.o'
    for path in (po,po2):path.write_bytes(run([comp],input=provider_source,env={'PATH':''}))
    assert po.read_bytes()==po2.read_bytes() and sha(po.read_bytes())==OSHA
    load_source=a.load_provider.read_bytes();assert sha(load_source)==LSHA
    lp=build/'load-provider.o';lp2=build/'load-provider2.o'
    for path in (lp,lp2):path.write_bytes(run([comp],input=load_source,env={'PATH':''}))
    assert lp.read_bytes()==lp2.read_bytes() and sha(lp.read_bytes())==LOSHA
    f,obj=native(build,comp,source,'cold-a',po,lp);g,obj2=native(build,comp,source,'cold-b',po2,lp2,True)
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    qmax=U64//BUCKET
    quotients=(0,1,2,3,4,5,10,(1<<31)-1,1<<31,(1<<31)+1,U32-1,U32,1<<32,(1<<32)+1,(1<<32)+2,(1<<32)+3,(1<<32)+4,(1<<32)+5,2<<32,(3<<32)+4,qmax-1,qmax)
    windows=sorted({v for q in quotients for v in (q*BUCKET-1,q*BUCKET,q*BUCKET+1,(q+1)*BUCKET-1) if 0<=v<=U64}|{U64})
    vals=(0,1,2047,2048,2049,1<<31,1<<63,U64-1,U64)
    rows=[(ssd,w,avg,mean) for ssd in (0,1) for w in windows for avg in vals for mean in vals]
    rng=random.Random(0xA76);rows.extend((rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64)) for _ in range(12000))
    d=H.sha256();stats={k:0 for k in ('ssd_bypass','wrapped_positive_index','wrapped_small_index','strict_load_round','calc_load_wrap','bucket0','bucket1','bucket2','bucket3','bucket4')}
    undefined=0;defined=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        if expected is None:
            assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(ERR,None);undefined+=1;continue
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<5Q',*row,expected));defined+=1
        ssd,w,avg,mean=row;stats['ssd_bypass']+=ssd
        if not ssd:
            q,i=detail(w);stats['wrapped_positive_index']+=q>U32
            stats['wrapped_small_index']+=q>U32 and i<4;stats['bucket'+str(i)]+=1
            exp=EXP[i];stats['strict_load_round']+=mean>=avg
            stats['calc_load_wrap']+=avg*exp+mean*(2048-exp)+(2047 if mean>=avg else 0)>U64
    assert all(stats.values()) and undefined>0,stats
    base=(0,BUCKET,1000000000,2000000000);shapes=0
    for row in (base,(1,U64,U64,U64)):
        for il in (0,1,31,32,33,64):
            for ol in (0,1,7,8,9,32):
                if (il,ol)!=(32,8):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[(v,0,0,0) for v in (2,3,U32,U64)]
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'ssd_bypass':(b'compare.ne(ss,zero)',b'compare.eq(ss,zero)',base),
      'bucket_constant':(b'const() {"value":250000000}',b'const() {"value":250000001}',base),
      'signed_narrowing':(b'bit.and(quotient,width)',b'bit.or(quotient,width)',base),
      'index_clamp':(b'call(above,four,ai)',b'call(above,ai,four)',base),
      'factor_value':(b'const() {"value":2039}',b'const() {"value":2038}',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name,po,lp)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    for other,sym in ((po,LOAD),(lp,PROV)):
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/(sym+'-missing.so'),obj,other],capture_output=True)
        assert miss.returncode!=0 and sym.encode() in miss.stderr
    old=b'q:u64 = int.div.checked(n,d)';assert provider_source.count(old)>=1
    badmath=build/'bad-math-provider.o';badmath.write_bytes(run([comp],input=provider_source.replace(old,b'q:u64 = int.add.wrap(n,d)',1),env={'PATH':''}))
    oldload=b'const() {"value":11}';assert load_source.count(oldload)==1
    badload=build/'bad-load-provider.o';badload.write_bytes(run([comp],input=load_source.replace(oldload,b'const() {"value":10}'),env={'PATH':''}))
    for nm,math,load in (('math',badmath,lp),('load',po,badload)):
        wrong,_=native(build,comp,source,'wrong-'+nm,math,load);assert call(wrong,base)!=(0,model(*base))
        bypass=(1,U64,U64,0);assert call(wrong,bypass)==(0,model(*bypass))
    type_bad=source.replace(b'(u64,u64) -> (u64)',b'(u64,u32) -> (u64)',1)
    type_bad2=source.replace(b'(u64,u64,u64) -> (u64)',b'(u32,u64,u64) -> (u64)',1)
    for badtype in (type_bad,type_bad2):
        refuse=S.run([comp],input=badtype,env={'PATH':''},capture_output=True)
        assert refuse.returncode!=0 and not refuse.stdout
    receipt={'status':'PASS','scope':'copied LP64 latency average arithmetic only','comparison_rows':defined,**stats,
      'provider_source_sha256':PSHA,'provider_object_sha256':OSHA,'provider_repository_commit':'295ae1c1adec44decc355b1ed949c70a980ae798','provider_git_blob':'cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61','load_provider_source_sha256':LSHA,'load_provider_object_sha256':LOSHA,'load_provider_repository_commit':'6d92065185d595c35e87fece6d43a549cfb57a5a','load_provider_git_blob':'61eeb00bf915d63de1e13ab0c867b53209903429','direct_relocations':2,'typed_mismatch_refused':True,'missing_provider_link_refused':True,'wrong_provider_numeric_detected':True,'wrong_provider_ssd_bypass_verified':True,'shape_refusals':shapes,'domain_refusals':len(invalid),'undefined_negative_index_refusals':undefined,'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
