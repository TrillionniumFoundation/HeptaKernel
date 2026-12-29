#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied zone descriptor numeric observations only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-zone-observations-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_zone_observations_v1.hepta'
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
#include <stddef.h>
#include <limits.h>
#include <stdbool.h>
typedef uint8_t __u8;
typedef uint64_t __u64,u64,sector_t;
struct block_device {sector_t bd_nr_sectors;};
struct gendisk {struct block_device *part0;};
"""+functions+b"""
_Static_assert(sizeof(struct blk_zone)==64,"zone width");
_Static_assert(offsetof(struct blk_zone,wp)==16,"wp offset");
_Static_assert(offsetof(struct blk_zone,cond)==25,"condition offset");
void original(u64 start,u64 len,u64 wp,u64 cap,__u8 cond,u64 *out) {
  struct block_device b={cap};struct gendisk d={&b};struct blk_zone z={0};
  z.start=start;z.len=len;z.wp=wp;z.cond=cond;
  out[0]=disk_zone_is_last(&d,&z);out[1]=blk_zone_wp_offset(&z);
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint64]*4+[C.c_uint8,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*2)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_zone_observations_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=40,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<5Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+16:]==oo[off+16:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
U64=(1<<64)-1
def model(start,length,wp,cap,cond):
    off=(wp-start)&U32 if cond in (2,3,4,255) else 0 if cond==1 else U32
    return int(((start+length)&U64)>=cap),off
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    ext=(0,1,2,511,512,U32,1<<32,1<<63,U64-1,U64)
    rows=[(s,l,w,c,cond) for s in ext for l in ext for w in ext for c in (0,1,512,U64) for cond in (0,1,2,3,4,5,13,14,15,255)]
    rows.extend((U64-1,2,1,0,cond) for cond in range(256))
    rng=random.Random(0x20B);rows.extend((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(256)) for _ in range(12000))
    d=H.sha256();stats={k:0 for k in ('last_wrap','last_equality','wp_subtract_wrap','wp_u32_narrow','condition_active_255','empty','other_sentinel')}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<7Q',*row,*result))
        s,l,w,c,cond=row
        stats['last_wrap']+=s+l>U64;stats['last_equality']+=((s+l)&U64)==c
        active=cond in (2,3,4,255)
        stats['wp_subtract_wrap']+=active and w<s;stats['wp_u32_narrow']+=active and ((w-s)&U64)>U32
        stats['condition_active_255']+=cond==255;stats['empty']+=cond==1;stats['other_sentinel']+=not active and cond!=1
    assert all(stats.values()),stats
    base=(7,9,9,16,255);shapes=0
    for row in (base,(U64,U64,U64,U64,0)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(40,16):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[(0,0,0,0,cond) for cond in (256,257,U32,U64)]
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'strict_last':(b'compare.le(ec,end)',b'compare.lt(ec,end)',base),
      'active_code':(b'compare.eq(cond,c255)',b'compare.ne(cond,c255)',base),
      'wp_subtract':(b'int.sub.wrap(dw,ds)',b'int.add.wrap(dw,ds)',base),
      'wp_width':(b'bit.and(diff,mask)',b'bit.or(diff,mask)',base),
      'empty_condition':(b'compare.eq(ic,empty)',b'compare.ne(ic,empty)',(0,0,0,0,1))}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'copied numeric zone descriptor observations only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
