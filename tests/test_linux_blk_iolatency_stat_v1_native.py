#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied latency union numerical init/sum only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-iolatency-stat-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_iolatency_stat_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U32=(1<<32)-1
ERR=(1<<64)-22
U64=(1<<64)-1
PROV='native_linux_div_u64_scalar_v1'
PSHA='726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3'
OSHA='a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b'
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
    prefix,body=functions.split(b'static inline void latency_stat_init(',1)
    code=b"""
#include <stdint.h>
#include <stdbool.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define __ID(a,b) a##b
#define __ID2(a,b) __ID(a,b)
#define __UNIQUE_ID(a) __ID2(a,__COUNTER__)
#define __types_ok(x,y) __builtin_types_compatible_p(typeof(x),typeof(y))
#define BUILD_BUG_ON_MSG(cond,msg) ((void)sizeof(cond))
"""+prefix+b"""
struct iolatency_grp {bool ssd;};
static inline void latency_stat_init("""+body+b"""
void original(u64 mode,u64 dm,u64 dn,u64 dx,u64 dc,u64 db,u64 sm,u64 sn,u64 sx,u64 sc,u64 sb,u64 *out) {
  struct iolatency_grp g={mode>=2};struct latency_stat dst={0},src={0};
  if(g.ssd){dst.ps.total=dm;dst.ps.missed=dn;src.ps.total=sm;src.ps.missed=sn;}
  else {dst.rqs=(struct blk_rq_stat){dm,dn,dx,(u32)dc,db};src.rqs=(struct blk_rq_stat){sm,sn,sx,(u32)sc,sb};}
  if(mode==0||mode==2)latency_stat_init(&g,&dst);else latency_stat_sum(&g,&dst,&src);
  if(g.ssd){out[0]=dst.ps.total;out[1]=dst.ps.missed;out[2]=out[3]=out[4]=0;}
  else {out[0]=dst.rqs.mean;out[1]=dst.rqs.min;out[2]=dst.rqs.max;out[3]=dst.rqs.nr_samples;out[4]=dst.rqs.batch;}
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-std=gnu2x','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint64]*11+[C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*5)();f(*row,out);return tuple(out)
def native(build,compiler,source,label,provider,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',PROV]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(PROV)==1
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*( [provider,obj] if reverse else [obj,provider] )])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_iolatency_stat_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=88,ol=40,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<11Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+40:]==oo[off+40:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<5Q',now[off:off+40])
def model(mode,mean,mn,mx,count,batch,sm,sn,sx,sc,sb):
    if mode==0:return 0,U64,0,0,0
    if mode==2:return 0,0,0,0,0
    if mode==3:return (mean+sm)&U64,(mn+sn)&U64,0,0,0
    total=(count+sc)&U32
    if total<=count:return mean,mn,mx,count,batch
    return ((sb+mean*count)&U64)//total,min(mn,sn),max(mx,sx),total,batch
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
    ext=(0,1,2,3,U32-1,U32)
    rows=[(mode,mean,mn,mx,count,batch,sm,sn,sx,sc,sb) for mode in range(4) for count in ext for sc in ext for mean,mn,mx,batch,sm,sn,sx,sb in ((0,1,2,3,4,5,6,7),(U64,U64,U64,U64,U64,U64,U64,U64),(1,2,U64,2,U64,0,3,U64),(U64-1,0,7,8,3,U64,9,10))]
    rng=random.Random(0x10A7)
    for _ in range(16000):
        rows.append((rng.randrange(4),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64)))
    d=H.sha256();stats={k:0 for k in ('rot_init','ssd_init','ssd_total_wrap','ssd_missed_wrap','rot_merge_div','rot_guard_noop','rot_count_wrap_noop','rot_numerator_wrap')}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<16Q',*row,*result))
        mode,mean,mn,mx,count,batch,sm,sn,sx,sc,sb=row
        stats['rot_init']+=mode==0;stats['ssd_init']+=mode==2
        stats['ssd_total_wrap']+=mode==3 and mean+sm>U64;stats['ssd_missed_wrap']+=mode==3 and mn+sn>U64
        if mode==1:
            total=(count+sc)&U32
            stats['rot_merge_div']+=total>count;stats['rot_guard_noop']+=total<=count
            stats['rot_count_wrap_noop']+=count+sc>U32
            stats['rot_numerator_wrap']+=total>count and sb+mean*count>U64
    assert all(stats.values()),stats
    base=(1,4,1,8,2,9,0,0,12,2,5);shapes=0
    for row in (base,(3,U64,U64,0,U32,0,U64,U64,0,U32,0)):
        for il in (0,1,87,88,89,104):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(88,40):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j,values in ((0,(4,U64)),(4,(1<<32,U64)),(9,(1<<32,U64))):
        for val in values:
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'ssd_init':(b'compare.eq(sm,two)',b'compare.ne(sm,two)',(2,1,2,3,4,5,6,7,8,9,10)),
      'ssd_total':(b'int.add.wrap(sdt,stt)',b'int.sub.wrap(sdt,stt)',(3,1,2,3,4,5,6,7,8,9,10)),
      'ssd_missed':(b'int.add.wrap(sdm,stm)',b'int.sub.wrap(sdm,stm)',(3,1,2,3,4,5,6,7,8,9,10)),
      'rot_count_wrap':(b'bit.and(combined,m32b)',b'bit.or(combined,m32b)',base),
      'rot_numerator':(b'int.add.wrap(msbatch,prod)',b'int.mul.wrap(msbatch,prod)',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name,po)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/'missing.so',obj],capture_output=True)
    assert miss.returncode!=0 and PROV.encode() in miss.stderr
    old=b'q:u64 = int.div.checked(dividend,d)';assert provider_source.count(old)>=1
    bad=build/'bad-math-provider.o';bad.write_bytes(run([comp],input=provider_source.replace(old,b'q:u64 = int.add.wrap(dividend,d)',1),env={'PATH':''}))
    wrong,_=native(build,comp,source,'wrong-provider',bad);assert call(wrong,base)!=(0,model(*base))
    for row in ((3,1,2,3,4,5,6,7,8,9,10),(1,4,1,8,U32,9,0,0,12,2,5),(0,*base[1:]),(2,*base[1:])):
        assert call(wrong,row)==(0,model(*row))
    type_bad=source.replace(b'(u64,u32) -> (u64)',b'(u64,u64) -> (u64)',1)
    refuse=S.run([comp],input=type_bad,env={'PATH':''},capture_output=True)
    assert refuse.returncode!=0 and not refuse.stdout
    receipt={'status':'PASS','scope':'copied latency union init/sum arithmetic only','comparison_rows':len(rows),**stats,
      'provider_source_sha256':PSHA,'provider_object_sha256':OSHA,'provider_repository_commit':'ef8a05240f1408792324d1036584e69fb1ed2fb1','provider_git_blob':'b7726b81864d67696159e8697beb1f95e26a1c63','direct_relocations':1,'typed_mismatch_refused':True,'missing_provider_link_refused':True,'wrong_provider_numeric_detected':True,'wrong_provider_bypass_verified':True,'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
