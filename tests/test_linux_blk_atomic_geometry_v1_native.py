#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied block-size order and unsigned atomic limit geometry only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-atomic-geometry-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_atomic_geometry_v1.hepta'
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
typedef uint32_t u32;
typedef uint64_t u64;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
static inline int fls(u32 n) {return n ? 32-__builtin_clz(n):0;}
static inline int fls64(u64 n) {return n ? 64-__builtin_clzll(n):0;}
struct queue_limits {unsigned int atomic_write_unit_min,atomic_write_unit_max,atomic_write_boundary_sectors,atomic_write_max_sectors;};
struct request_queue {struct queue_limits limits;};
"""+functions+b"""
void original(unsigned int size,unsigned int mn,unsigned int mx,unsigned int bd,unsigned int ms,u64 *out) {
  struct request_queue q={{mn,mx,bd,ms}};
  out[0]=blksize_bits(size);out[1]=queue_atomic_write_unit_min_bytes(&q);
  out[2]=queue_atomic_write_unit_max_bytes(&q);out[3]=queue_atomic_write_boundary_bytes(&q);
  out[4]=queue_atomic_write_max_bytes(&q);
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32]*5+[C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*5)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_atomic_geometry_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=40,ol=40,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<5Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+40:]==oo[off+40:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<5Q',now[off:off+40])
def model(size,mn,mx,bd,ms):
    sectors=size//512
    return 9+(max(0,sectors-1)).bit_length(),mn,mx,(bd*512)&U32,(ms*512)&U32
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    sz=sorted({257,511,512,513,1023,1024,1025,U32,*[v for i in range(9,32) for v in ((1<<i)-1,1<<i,(1<<i)+1,min(U32,(1<<i)+511),min(U32,(1<<i)+512))]})
    ext=(0,1,2,7,511,512,513,(1<<23)-1,1<<23,(1<<23)+1,U32-1,U32)
    rows=[(s,lo,hi,b,m) for s in sz for lo,hi in ((0,0),(1,U32),(U32,1)) for b in ext for m in ext]
    rng=random.Random(0xC011);rows.extend(tuple([rng.randrange(257,1<<32)]+[rng.randrange(1<<32) for _ in range(4)]) for _ in range(12000))
    d=H.sha256();stats={'boundary_u32_wrap':0,'maximum_u32_wrap':0,'non_power_size':0,'below_sector_size':0,'ceil_order_increase':0}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<10Q',*row,*result))
        s,_,_,b,m=row
        stats['boundary_u32_wrap']+=b*512>U32;stats['maximum_u32_wrap']+=m*512>U32;stats['non_power_size']+=bool(s&(s-1));stats['below_sector_size']+=s<512
        u=s//512;stats['ceil_order_increase']+=u>1 and bool(u&(u-1))
    assert all(stats.values()),stats
    base=(1536,1,2,1,2);shapes=0
    for row in (base,(U32,U32,U32,U32,U32)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(40,40):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[(v,1,2,3,4) for v in (0,1,255,256,1<<32,(1<<64)-1)]
    for j in range(1,5):
        for v in (1<<32,(1<<64)-1):
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'wrong_ceil_increment':(b'int.add.wrap(log,o)',b'int.add.wrap(log,log)',(4096,1,2,3,4)),
      'size_units_shift':(b'const() {"value":9}',b'const() {"value":8}',base),
      'boundary_width':(b'bit.and(bound,width)',b'bit.or(bound,width)',base),
      'maximum_width':(b'bit.and(maxbytes,width)',b'bit.or(maxbytes,width)',base),
      'unit_min_max_swap':(b'call(eo,o8,en)',b'call(eo,o8,ex)',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'copied block-size order and unsigned atomic limit byte geometry only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
