#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied zone mask and offset geometry only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-zone-offset-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_zone_offset_v1.hepta'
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
    result={}
    for config in (0,1):
        code=b"""
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64,sector_t;
typedef unsigned int blk_features_t;
#define __force
#define IS_ENABLED(x) (x)
struct queue_limits {unsigned int chunk_sectors;blk_features_t features;};
struct request_queue {struct queue_limits limits;};
struct block_device {struct request_queue *bd_queue;};
"""+functions+b"""
void original(sector_t sector,unsigned int chunk,unsigned int features,u64 *out) {
  struct request_queue q={{chunk,features}};struct block_device b={&q};
  out[0]=bdev_zone_sectors(&b);out[1]=bdev_zone_start(&b,sector);
  out[2]=bdev_offset_from_zone_start(&b,sector);out[3]=bdev_is_zone_start(&b,sector);
  out[4]=bdev_is_zone_aligned(&b,sector);
}
"""
        src=build/(label+str(config)+'.c');src.write_bytes(code);so=src.with_suffix('.so')
        run(['gcc','-Wall','-Wextra','-Werror','-DCONFIG_BLK_DEV_ZONED='+str(config),*flags,'-fPIC','-shared',src,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32,C.POINTER(C.c_uint64)];f.restype=None
        result[config]=f
    return result
def cref(functions,row):
    sector,chunk,features,config=row
    out=(C.c_uint64*5)();functions[config](sector,chunk,features,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_zone_offset_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=32,ol=40,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<4Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+40:]==oo[off+40:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<5Q',now[off:off+40])
def model(sector,chunk,features,config):
    size=chunk if config and features&1024 else 0
    mask=(size-1)&((1<<64)-1)
    offset=sector&mask
    return size,sector&~mask,offset,int(offset==0),int(offset==0)
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    max64=(1<<64)-1
    chunks=sorted({0,1,2,3,U32,*[v for i in range(1,32) for v in ((1<<i)-1,1<<i,(1<<i)+1)]})
    sectors=(0,1,2,3,511,512,513,(1<<32)-1,1<<32,1<<63,max64-1,max64)
    rows=[(s,c,features,config) for s in sectors for c in chunks for features in (0,1,1023,1024,1025,2048,U32) for config in (0,1)]
    rng=random.Random(0x20CE);rows.extend((rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(2)) for _ in range(12000))
    d=H.sha256();stats={'zero_size_wrap':0,'non_power_size':0,'nonpower_mask_not_modulo':0,'config_disabled_feature_set':0,'aligned':0}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<9Q',*row,*result))
        sector,chunk,features,config=row;size,_,offset,aligned,_=result
        stats['zero_size_wrap']+=size==0;stats['non_power_size']+=size>0 and bool(size&(size-1))
        stats['nonpower_mask_not_modulo']+=size>0 and offset!=sector%size
        stats['config_disabled_feature_set']+=config==0 and bool(features&1024)
        stats['aligned']+=aligned
    assert all(stats.values()),stats
    base=(10,3,1024,1);shapes=0
    for row in (base,(max64,U32,U32,1)):
        for il in (0,1,31,32,33,64):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(32,40):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j in (1,2):
        for v in (1<<32,max64):
            row=list(base);row[j]=v;invalid.append(tuple(row))
    invalid.extend((9,3,1024,v) for v in (2,3,1024,max64))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'feature_bit':(b'const() {"value":1024}',b'const() {"value":2048}',base),
      'config_gate':(b'enabled:bool = bool.and(a,b)',b'enabled:bool = bool.or(a,b)',(9,3,1024,0)),
      'mask_size':(b'int.sub.wrap(size,one)',b'int.add.wrap(size,one)',base),
      'start_mask':(b'bit.and(es,inv)',b'bit.and(es,mask)',base),
      'alignment_inverted':(b'compare.eq(offset,zero)',b'compare.ne(offset,zero)',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'copied zone mask geometry only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
