#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied zone hash size and capacity observations only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-zone-hash-values-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_zone_hash_values_v1.hepta'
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
typedef uint64_t u64;
struct gendisk {unsigned int zone_wplugs_hash_bits,nr_zones,zone_capacity,last_zone_capacity;};
struct blk_zone_wplug {unsigned int zone_no,wp_offset;};
"""+functions+b"""
void original(unsigned int bits,unsigned int n,unsigned int cap,unsigned int last,unsigned int z,unsigned int off,u64 *out) {
  struct gendisk d={bits,n,cap,last};struct blk_zone_wplug w={z,off};
  out[0]=disk_zone_wplugs_hash_size(&d);out[1]=disk_zone_wplug_is_full(&d,&w);
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32]*6+[C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*2)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_zone_hash_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=48,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<6Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+16:]==oo[off+16:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def model(bits,n,cap,last,z,off):
    chosen=cap if z<((n-1)&U32) else last
    return 1<<bits,int(off>=chosen)
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    ext=(0,1,2,3,255,256,1<<31,U32-1,U32)
    rows=[(bits,n,cap,last,z,off) for bits in range(32) for n in ext for cap,last in ((0,U32),(1,2),(U32,0)) for z in ext for off in ext]
    rng=random.Random(0x20AA);rows.extend((rng.randrange(32),*[rng.randrange(1<<32) for _ in range(5)]) for _ in range(12000))
    d=H.sha256();stats={k:0 for k in ('hash_bit31','zero_zone_count_wrap','selected_last','selected_earlier','full_equal')}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<8Q',*row,*result))
        bits,n,cap,last,z,off=row;prior=z<((n-1)&U32)
        stats['hash_bit31']+=bits==31;stats['zero_zone_count_wrap']+=n==0
        stats['selected_last']+=not prior;stats['selected_earlier']+=prior
        stats['full_equal']+=off==(cap if prior else last)
    assert all(stats.values()),stats
    base=(31,2,5,7,1,7);shapes=0
    for row in (base,(0,0,0,0,0,0)):
        for il in (0,1,47,48,49,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(48,16):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    undefined=[(bit,0,0,0,0,0) for bit in range(32,256)]
    for idx,row in enumerate(undefined):assert call(f,row,skew=idx%8)==(ERR,None)
    invalid=[]
    for j in range(6):
        for val in (1<<32,(1<<64)-1):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'hash_shift':(b'int.shl.checked(one,eh)',b'int.shr.checked(one,eh)',base),
      'zero_count_width':(b'bit.and(sub,mask)',b'bit.or(sub,mask)',(1,0,1,9,U32,1)),
      'earlier_strict':(b'compare.lt(ez,threshold)',b'compare.le(ez,threshold)',(1,2,5,7,1,6)),
      'full_inclusive':(b'compare.le(cap,ew)',b'compare.lt(cap,ew)',base),
      'maximum_hash_boundary':(b'compare.le(hashbits,limit)',b'compare.lt(hashbits,limit)',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'copied numeric zone hash size and capacity observations only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'undefined_shift_refusals':len(undefined),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
