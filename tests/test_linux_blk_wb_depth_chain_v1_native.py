#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied two-function depth and limit arithmetic only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-wb-depth-chain-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_wb_depth_chain_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U32=(1<<32)-1
ERR=(1<<64)-22
PROV='native_linux_blk_depth_scalar_v1'
PROV_SRC=ROOT/'src/linux_blk_depth_scalar_v1.hepta'
PSHA='cd83fe476f56ff05809aaccd881045b0cc00698faeec3df3a00121f76c91d33e'
OSHA='9322fa7355248a680191f737e1ca005655d263e75fafb4f06912757b2ea00c0e'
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
    prefix,body=functions.split(b'static void calc_wb_limits(',1)
    code=b"""
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
typedef uint64_t u64;
_Static_assert(sizeof(int)==4 && sizeof(unsigned long)==8,"LP64 source profile");
#define __ID(a,b) a##b
#define __ID2(a,b) __ID(a,b)
#define __UNIQUE_ID(a) __ID2(a,__COUNTER__)
#define __types_ok(x,y) __builtin_types_compatible_p(typeof(x),typeof(y))
#define BUILD_BUG_ON_MSG(cond,msg) ((void)sizeof(cond))
"""+prefix+b"""
struct rq_wb {struct rq_depth rq_depth;unsigned long min_lat_nsec;unsigned int wb_normal,wb_background;};
static void calc_wb_limits("""+body+b"""
void original(unsigned int q,unsigned int d,int step,unsigned long latency,u64 *out) {
  struct rq_wb r={0};r.rq_depth.queue_depth=q;r.rq_depth.default_depth=d;r.rq_depth.scale_step=step;r.min_lat_nsec=latency;
  out[1]=rq_depth_calc_max_depth(&r.rq_depth);out[0]=r.rq_depth.max_depth;
  calc_wb_limits(&r);out[2]=r.wb_normal;out[3]=r.wb_background;
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-std=gnu2x','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_uint32,C.c_int32,C.c_uint64,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*4)();f(row[0],row[1],sgn(row[2]),row[3],out);return tuple(out)
def native(build,compiler,source,label,provider,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',PROV]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(PROV)==1
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([provider,obj] if reverse else [obj,provider])])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    lib=C.CDLL(str(so));f=lib.native_linux_blk_wb_depth_chain_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    scalar=getattr(lib,PROV);scalar.argtypes=[C.c_uint32]*3;scalar.restype=C.c_uint64
    return f,obj,scalar
def call(f,row,il=32,ol=32,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<4Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+32:]==oo[off+32:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<4Q',now[off:off+32])
def sgn(step):return step if step<1<<31 else step-(1<<32)
def depth_model(q,d,stepbits):
    step=sgn(stepbits)
    if q==1:return (1,0) if step>0 else (2,1)
    depth=min(q,d)
    if step>0:return 1+(((depth-1)&U32)>>min(step,31)),0
    if step==0:return depth,0
    if step< -31:return None
    depth=(1+(((depth-1)&U32)<<-step))&U32
    maxd=((3*q)&U32)//4
    return (maxd,1) if depth>maxd else (depth,0)
def model(q,d,stepbits,latency):
    depth=depth_model(q,d,stepbits)
    if depth is None:return None
    value,flag=depth
    if latency==0:return value,flag,0,0
    if value<=2:return value,flag,value,1
    return value,flag,((value+1)&U32)//2,((value+3)&U32)//4
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();provider_source=PROV_SRC.read_bytes();assert sha(provider_source)==PSHA
    po=build/'provider.o';po2=build/'provider2.o'
    for path in (po,po2):path.write_bytes(run([comp],input=provider_source,env={'PATH':''}))
    assert po.read_bytes()==po2.read_bytes() and sha(po.read_bytes())==OSHA
    f,obj,scalar=native(build,comp,source,'cold-a',po);g,obj2,scalar2=native(build,comp,source,'cold-b',po2,True)
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    ext=(0,1,2,3,4,31,32,63,64,255,256,65535,1<<30,1<<31,U32-1,U32)
    steps=tuple(range(-40,41))+(-(1<<31),-(1<<31)+1,(1<<31)-1);max64=(1<<64)-1
    rows=[(q,dep,step&U32,lat) for q in ext for dep in ext for step in steps for lat in (0,1,max64)]
    rng=random.Random(0xB3D);rows.extend((rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<64)) for _ in range(8000))
    rows.extend((rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(-31,32)&U32,rng.randrange(1<<64)) for _ in range(12000))
    d=H.sha256();stats={k:0 for k in ('single_depth','disabled_limits','depth_zero_enabled','normal_add_wrap','background_add_wrap','depth_capped','max_depth_high')}
    defined=0;undefined=0;direct=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        if expected is None:
            assert scalar(*row[:3])==scalar2(*row[:3])==max64
            assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(ERR,None),row;undefined+=1;continue
        assert all(cref(c,row)==expected for c in cs),row
        packed=expected[0]|(expected[1]<<32)
        assert scalar(*row[:3])==scalar2(*row[:3])==packed
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<8Q',*row,*expected));defined+=1;direct+=2
        q,dep,step,lat=row;value,flag,normal,bg=expected
        stats['single_depth']+=q==1;stats['disabled_limits']+=lat==0;stats['depth_zero_enabled']+=lat!=0 and value==0
        stats['normal_add_wrap']+=lat!=0 and value+1>U32;stats['background_add_wrap']+=lat!=0 and value+3>U32
        stats['depth_capped']+=flag;stats['max_depth_high']+=value>=1<<31
    assert all(stats.values()) and undefined>0,stats
    base=(64,16,0,1);shapes=0
    for row in (base,(1,0,1<<31,0)):
        for il in (0,1,31,32,33,64):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(32,32):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j in range(3):
        for v in (1<<32,max64):
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'disabled_limits':(b'compare.eq(ll,zero)',b'compare.ne(ll,zero)',base),
      'small_depth_boundary':(b'compare.le(ed,two)',b'compare.lt(ed,two)',(1,0,0,1)),
      'normal_rounding':(b'int.add.wrap(gd,g1)',b'int.add.wrap(gd,g3)',base),
      'background_wrap':(b'bit.and(a3,m32)',b'bit.or(a3,m32)',(U32,U32,0,1)),
      'normal_wrap':(b'bit.and(a1,m32)',b'bit.or(a1,m32)',(U32,U32,0,1))}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_,_=native(build,comp,source.replace(old,new),'mut-'+name,po)
        expected=model(*row);assert expected is not None
        assert call(mut,row)!=(0,expected),name;detected.append(name)
    miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/'missing.so',obj],capture_output=True)
    assert miss.returncode!=0 and PROV.encode() in miss.stderr
    old=b'compare.le(gf,gd)';assert provider_source.count(old)==1
    bad=build/'bad-depth-provider.o';bad.write_bytes(run([comp],input=provider_source.replace(old,b'compare.lt(gd,gf)'),env={'PATH':''}))
    wrong,_,_=native(build,comp,source,'wrong-provider',bad)
    assert call(wrong,base)!=(0,model(*base))
    type_bad=source.replace(b'(u32,u32,u32) -> (u64)',b'(u64,u32,u32) -> (u64)',1)
    refusal=S.run([comp],input=type_bad,env={'PATH':''},capture_output=True)
    assert refusal.returncode!=0 and not refusal.stdout
    receipt={'status':'PASS','scope':'copied two-function depth and limit arithmetic only','comparison_rows':defined,**stats,
      'provider_source_sha256':PSHA,'provider_object_sha256':OSHA,'typed_provider_direct_calls':direct,'typed_provider_undefined_refusals':2*undefined,'direct_relocations':1,'missing_provider_link_refused':True,'wrong_provider_numeric_detected':True,'typed_mismatch_refused':True,'shape_refusals':shapes,'domain_refusals':len(invalid),'undefined_shift_refusals':undefined,'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
