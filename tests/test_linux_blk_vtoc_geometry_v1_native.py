#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied VTOC cylinder/head numeric geometry only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-vtoc-geometry-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_vtoc_geometry_v1.hepta'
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
typedef uint16_t __u16;
typedef uint8_t __u8;
typedef uint64_t u64,sector_t;
"""+functions+b"""
_Static_assert(sizeof(struct vtoc_cchh)==4,"cchh size");
_Static_assert(sizeof(struct vtoc_cchhb)==5,"cchhb size");
_Static_assert(offsetof(struct vtoc_cchhb,b)==4,"block offset");
void original(__u16 cc,__u16 hh,__u8 b,__u8 heads,__u8 sectors,u64 *out) {
  struct vtoc_cchh a={cc,hh};struct vtoc_cchhb x={cc,hh,b};
  struct hd_geometry g={heads,sectors,0,0};
  out[0]=cchh2blk(&a,&g);out[1]=cchhb2blk(&x,&g);
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint16]*2+[C.c_uint8]*3+[C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*2)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_vtoc_geometry_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=40,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<5Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+16:]==oo[off+16:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def model(cc,hh,b,heads,sectors):
    cylinder=((hh>>4)<<16)+cc
    head=hh%16
    value=(cylinder*heads+head)*sectors
    return value,value+b
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    ext=(0,1,2,15,16,255,256,65520,65535)
    small=(0,1,2,15,16,254,255)
    rows=[(cc,hh,b,heads,sectors) for cc in ext for hh in ext for b in (0,1,255) for heads in small for sectors in small]
    rows.extend((65535,hh,255,255,255) for hh in range(65536))
    rng=random.Random(0xC11);rows.extend(tuple([rng.randrange(1<<16) for _ in range(2)]+[rng.randrange(256) for _ in range(3)]) for _ in range(12000))
    d=H.sha256();stats={'extended_cylinder':0,'large_output':0,'zero_heads':0,'zero_sectors':0,'nonzero_block':0,'head_exceeds_geometry':0}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<7Q',*row,*result))
        cc,hh,b,heads,sectors=row
        stats['extended_cylinder']+=hh>=16;stats['large_output']+=result[1]>U32;stats['zero_heads']+=heads==0
        stats['zero_sectors']+=sectors==0;stats['nonzero_block']+=b!=0;stats['head_exceeds_geometry']+=hh%16>=heads
    assert all(stats.values()),stats
    base=(1,17,3,2,4);shapes=0
    for row in (base,(65535,65535,255,255,255)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(40,16):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j in range(5):
        for v in ((1<<16) if j<2 else 256,(1<<64)-1):
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'extended_cylinder_shift':(b'const() {"value":12}',b'const() {"value":11}',base),
      'extended_cylinder_mask':(b'const() {"value":65520}',b'const() {"value":65535}',base),
      'head_mask':(b'const() {"value":15}',b'const() {"value":7}',(1,25,3,2,4)),
      'block_omitted':(b'int.add.wrap(startblk,eb)',b'int.add.wrap(startblk,hs)',base),
      'geometry_factors':(b'int.mul.wrap(ch,es)',b'int.mul.wrap(ch,en)',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'copied VTOC cylinder/head arithmetic only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
