#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied passive zone-append and stream count observations only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-queue-append-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_queue_append_v1.hepta'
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
typedef uint64_t u64;
typedef uint8_t u8;
typedef unsigned int blk_features_t;
#define __force
#define IS_ENABLED(x) (x)
struct queue_limits {blk_features_t features;unsigned int max_hw_zone_append_sectors,max_zone_append_sectors;unsigned short max_write_streams;};
struct request_queue {struct queue_limits limits;};
struct block_device {struct request_queue *bd_queue;u8 copied_partno;};
static inline u8 bdev_partno(const struct block_device *b) {return b->copied_partno;}
"""+functions+b"""
void original(unsigned int features,unsigned int hw,unsigned int app,unsigned short streams,u8 part,u64 *out) {
  struct request_queue q={{features,hw,app,streams}};struct block_device b={&q,part};
  out[0]=queue_emulates_zone_append(&q);out[1]=bdev_emulates_zone_append(&b);
  out[2]=bdev_max_zone_append_sectors(&b);out[3]=bdev_max_write_streams(&b);
}
"""
        src=build/(label+str(config)+'.c');src.write_bytes(code);so=src.with_suffix('.so')
        run(['gcc','-Wall','-Wextra','-Werror','-DCONFIG_BLK_DEV_ZONED='+str(config),*flags,'-fPIC','-shared',src,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32]*3+[C.c_uint16,C.c_uint8,C.POINTER(C.c_uint64)];f.restype=None
        result[config]=f
    return result
def cref(functions,row):
    features,config,hw,app,streams,part=row
    out=(C.c_uint64*4)();functions[config](features,hw,app,streams,part,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_queue_append_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=48,ol=32,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<6Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+32:]==oo[off+32:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<4Q',now[off:off+32])
def model(features,config,hw,app,streams,part):
    observed=int(bool(features&1024 and config and not hw))
    return observed,observed,app,streams if part==0 else 0
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    max64=(1<<64)-1;ext=(0,1,2,1023,1024,1025,2048,U32)
    rows=[(features,config,hw,app,streams,part) for features in ext for config in (0,1) for hw in ext for app in (0,1,U32) for streams in (0,1,65535) for part in (0,1,255)]
    rows.extend((1024,1,0,U32,65535,part) for part in range(256))
    rows.extend((features,1,0,3,65535,0) for features in range(65536))
    rng=random.Random(0xA99);rows.extend((rng.randrange(1<<32),rng.randrange(2),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(65536),rng.randrange(256)) for _ in range(12000))
    d=H.sha256();stats={k:0 for k in ('emulated_observation','disabled_profile_with_feature','hw_nonzero_with_feature','partition_zero_streams','whole_streams_nonzero')}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<10Q',*row,*result))
        features,config,hw,app,streams,part=row
        stats['emulated_observation']+=result[0];stats['disabled_profile_with_feature']+=not config and bool(features&1024)
        stats['hw_nonzero_with_feature']+=bool(features&1024 and config and hw)
        stats['partition_zero_streams']+=part!=0 and streams!=0
        stats['whole_streams_nonzero']+=part==0 and streams!=0
    assert all(stats.values()),stats
    base=(1024,1,0,17,65535,0);shapes=0
    for row in (base,(0,0,0,0,0,255)):
        for il in (0,1,47,48,49,64):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(48,32):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j,vs in ((0,(1<<32,max64)),(1,(2,255)),(2,(1<<32,max64)),(3,(1<<32,max64)),(4,(65536,max64)),(5,(256,max64))):
        for val in vs:
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'feature_bit':(b'const() {"value":1024}',b'const() {"value":2048}',base),
      'config_and':(b'bool.and(feat,cfg)',b'bool.or(feat,cfg)',(1024,0,0,17,65535,0)),
      'hw_zero_gate':(b'compare.eq(eh,z)',b'compare.ne(eh,z)',base),
      'partition_gate':(b'compare.eq(ep,z)',b'compare.ne(ep,z)',base),
      'append_value':(b'call(eo,o16,ea)',b'call(eo,o16,eh)',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'copied passive append and stream numeric observations only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
