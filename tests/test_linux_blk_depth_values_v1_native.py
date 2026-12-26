#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied numerical depth calculator only; no real queue or throttling."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-depth-values-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_depth_values_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U32=(1<<32)-1
ERR=(1<<64)-22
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
    code=b"""
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
typedef uint64_t u64;
_Static_assert(sizeof(int)==4,"32-bit int source profile");
#define __ID(a,b) a##b
#define __ID2(a,b) __ID(a,b)
#define __UNIQUE_ID(a) __ID2(a,__COUNTER__)
#define __types_ok(x,y) __builtin_types_compatible_p(typeof(x),typeof(y))
#define BUILD_BUG_ON_MSG(cond,msg) ((void)sizeof(cond))
"""+functions+b"""
void original(unsigned int q,unsigned int d,int step,u64 *out) {
  struct rq_depth r={0};r.queue_depth=q;r.default_depth=d;r.scale_step=step;
  out[1]=rq_depth_calc_max_depth(&r);out[0]=r.max_depth;
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-std=gnu2x','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32,C.c_uint32,C.c_int32,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*2)();f(row[0],row[1],sgn(row[2]),out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_depth_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=24,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<3Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+16:]==oo[off+16:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def sgn(step):return step if step<1<<31 else step-(1<<32)
def model(q,d,stepbits):
    step=sgn(stepbits)
    if q==1:return (1,0) if step>0 else (2,1)
    depth=min(q,d)
    if step>0:return 1+(((depth-1)&U32)>>min(step,31)),0
    if step==0:return depth,0
    if step< -31:return None
    depth=(1+(((depth-1)&U32)<<-step))&U32
    maxd=((3*q)&U32)//4
    return (maxd,1) if depth>maxd else (depth,0)
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    ext=(0,1,2,3,4,31,32,63,64,255,256,65535,1<<30,1<<31,U32-1,U32)
    steps=tuple(range(-40,41))+(-(1<<31),-(1<<31)+1,(1<<31)-1)
    rows=[(q,dep,step&U32) for q in ext for dep in ext for step in steps]
    rng=random.Random(0xD3F);rows.extend((rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32)) for _ in range(16000))
    rows.extend((rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(-31,32)&U32) for _ in range(12000))
    d=H.sha256();stats={k:0 for k in ('single_depth','single_depth_negative_extreme','down_clamped_shift','up_base_wrap','up_cap_wrap','up_shift_wrap','capped','zero_default')}
    defined=0;undefined=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        if expected is None:
            assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(ERR,None),row;undefined+=1;continue
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<5Q',*row,*expected));defined+=1
        q,dep,s=row;step=sgn(s)
        stats['single_depth']+=q==1;stats['single_depth_negative_extreme']+=q==1 and step< -31
        stats['down_clamped_shift']+=q!=1 and step>31;stats['zero_default']+=dep==0
        if q!=1 and step<0:
            stats['up_base_wrap']+=min(q,dep)==0;stats['up_cap_wrap']+=q*3>U32
            stats['up_shift_wrap']+=(((min(q,dep)-1)&U32)<<-step)>U32
            stats['capped']+=expected[1]
    assert all(stats.values()) and undefined>0,stats
    base=(64,16,(-2)&U32);shapes=0
    for row in (base,(1,0,1<<31)):
        for il in (0,1,23,24,25,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(24,16):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j in range(3):
        for v in (1<<32,(1<<64)-1):
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'single_depth_gate':(b'compare.eq(cd,one)',b'compare.ne(cd,one)',(1,16,0)),
      'down_shift':(b'int.shr.checked(narrow,amount)',b'int.shl.checked(narrow,amount)',(64,16,2)),
      'up_u32_shift':(b'bit.and(wide,umask)',b'bit.or(wide,umask)',(64,1,(-2)&U32)),
      'max_depth_wrap':(b'bit.and(product,umask)',b'bit.or(product,umask)',(64,64,(-1)&U32)),
      'negative_shift_boundary':(b'compare.le(magnitude,thirtyone)',b'compare.lt(magnitude,thirtyone)',(64,16,(-31)&U32))}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        expected=model(*row);assert expected is not None
        assert call(mut,row)!=(0,expected),name;detected.append(name)
    receipt={'status':'PASS','scope':'copied numerical depth calculator only','comparison_rows':defined,**stats,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'undefined_shift_refusals':undefined,'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
