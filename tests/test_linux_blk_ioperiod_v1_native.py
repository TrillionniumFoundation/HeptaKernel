#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied period/margin arithmetic only; no real timer or queue."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-ioperiod-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_ioperiod_v1.hepta'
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
    prefix,body=functions.split(b'static void ioc_refresh_margins(',1)
    code=b"""
#include <stdint.h>
#include <limits.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
_Static_assert(sizeof(int)==4 && sizeof(unsigned long)==8,"LP64");
#define __ID(a,b) a##b
#define __ID2(a,b) __ID(a,b)
#define __UNIQUE_ID(a) __ID2(a,__COUNTER__)
#define statically_true(x) (__builtin_constant_p(x) && (x))
#define __types_ok3(x,y,z) (__builtin_types_compatible_p(typeof(x),typeof(y)) && __builtin_types_compatible_p(typeof(x),typeof(z)))
#define BUILD_BUG_ON_MSG(cond,msg) ((void)sizeof(cond))
#define lockdep_assert_held(x) ((void)0)
"""+prefix+b"""
struct ioc_params {u32 qos[NR_QOS_PARAMS];};
struct ioc {struct ioc_params params;u32 period_us,timer_slack_ns;u64 vtime_base_rate;struct ioc_margins margins;};
static void ioc_refresh_margins("""+body+b"""
void original(u32 rp,u32 rl,u32 wp,u32 wl,u64 rate,u64 *out) {
  struct ioc q={0};q.params.qos[QOS_RPPM]=rp;q.params.qos[QOS_RLAT]=rl;
  q.params.qos[QOS_WPPM]=wp;q.params.qos[QOS_WLAT]=wl;q.vtime_base_rate=rate;
  ioc_refresh_period_us(&q);
  out[0]=q.period_us;out[1]=q.timer_slack_ns;out[2]=(u64)q.margins.min;
  out[3]=(u64)q.margins.low;out[4]=(u64)q.margins.target;
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32]*4+[C.c_uint64,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*5)();f(*row,out);return tuple(out)
def native(build,compiler,source,label,provider,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',PROV]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(PROV)==3
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*( [provider,obj] if reverse else [obj,provider] )])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_ioperiod_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=40,ol=40,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<5Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+40:]==oo[off+40:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<5Q',now[off:off+40])
def details(rp,rl,wp,wl,rate):
    ppm,lat=(rp,rl) if rl>=wl else (wp,wl)
    multi=max(((1000000-ppm)&U32)//50000,2) if ppm else 2
    raw=multi*lat
    period=min(1000000,max(1000,raw&U32))
    return ppm,raw,period
def model(rp,rl,wp,wl,rate):
    ppm,raw,period=details(rp,rl,wp,wl,rate)
    return period,period*1000//100,*[((period*pct//100)*rate)&U64 for pct in (10,20,50)]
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
    pp=(0,1,49999,50000,50001,500000,900000,999999,1000000,1000001,U32-1,U32)
    ls=(0,1,499,500,501,1000,1000000,1<<31,U32-1,U32)
    rows=[(rp,rl,wp,wl,rate) for rp in pp for wp in pp for rl in ls for wl in ls for rate in (0,1,1<<63,U64)]
    rng=random.Random(0x10C0);rows.extend((rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<64)) for _ in range(12000))
    d=H.sha256();stats={k:0 for k in ('read_tie','zero_ppm','unsigned_ppm_wrap','period_product_wrap','minimum_clamp','maximum_clamp','margin_wrap','margin_negative_bits')}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<10Q',*row,*result))
        rp,rl,wp,wl,rate=row;ppm,raw,period=details(*row)
        stats['read_tie']+=rl==wl and rp!=wp;stats['zero_ppm']+=ppm==0
        stats['unsigned_ppm_wrap']+=ppm>1000000;stats['period_product_wrap']+=raw>U32
        stats['minimum_clamp']+=(raw&U32)<1000;stats['maximum_clamp']+=(raw&U32)>1000000
        stats['margin_wrap']+=bool((period*50//100)*rate>U64)
        stats['margin_negative_bits']+=any(x>=1<<63 for x in result[2:])
    assert all(stats.values()),stats
    base=(500000,500,900000,500,123);shapes=0
    for row in (base,(U32,U32,U32,U32,U64)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(40,40):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j in range(4):
        for val in (1<<32,U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'read_tie':(b'compare.le(swl,srl)',b'compare.lt(swl,srl)',base),
      'ppm_wrap':(b'bit.and(diff,m32)',b'bit.or(diff,m32)',base),
      'period_wrap':(b'bit.and(prod,m32)',b'bit.or(prod,m32)',base),
      'margin_percent':(b'c10:u64 = const() {"value":10}',b'c10:u64 = const() {"value":11}',base),
      'timer_slack_factor':(b'thousand:u64 = const() {"value":1000}',b'thousand:u64 = const() {"value":1001}',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name,po)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/'missing.so',obj],capture_output=True)
    assert miss.returncode!=0 and PROV.encode() in miss.stderr
    old=b'q:u64 = int.div.checked(n,d)';assert provider_source.count(old)>=1
    bad=build/'bad-math-provider.o';bad.write_bytes(run([comp],input=provider_source.replace(old,b'q:u64 = int.add.wrap(n,d)',1),env={'PATH':''}))
    wrong,_=native(build,comp,source,'wrong-provider',bad);assert call(wrong,base)!=(0,model(*base))
    type_bad=source.replace(b'(u64,u64) -> (u64)',b'(u64,u32) -> (u64)',1)
    refuse=S.run([comp],input=type_bad,env={'PATH':''},capture_output=True)
    assert refuse.returncode!=0 and not refuse.stdout
    receipt={'status':'PASS','scope':'copied LP64 period and margin arithmetic only','comparison_rows':len(rows),**stats,
      'provider_source_sha256':PSHA,'provider_object_sha256':OSHA,'provider_repository_commit':'295ae1c1adec44decc355b1ed949c70a980ae798','provider_git_blob':'cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61','direct_relocations':3,'typed_mismatch_refused':True,'missing_provider_link_refused':True,'wrong_provider_numeric_detected':True,'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
