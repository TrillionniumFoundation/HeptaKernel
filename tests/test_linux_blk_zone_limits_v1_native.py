#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied zoned limits, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-zone-limits-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_zone_limits_v1.hepta'
PIN = 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
ERR = (1<<64)-22
U32 = (1<<32)-1
U64 = (1<<64)-1
def sha(data): return H.sha256(data).hexdigest()
def ident(data):
    return {'bytes':len(data),'sha256':sha(data),'git_blob_sha1':H.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()}
def run(cmd,**kw): return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text())
    assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    fixture=ROOT/lock['fixture']['path'];data=fixture.read_bytes()
    assert ident(data)=={k:v for k,v in lock['fixture'].items() if k!='path'}
    if original:
        items={}
        for name,want in lock['upstream'].items():
            raw=(original/Path(name).name).read_bytes()
            assert ident(raw)==want
            items[name]=raw
        extracts=[]
        for f,sig,term,include in lock['extraction_rules']:
            raw=items[f];start=raw.index(sig.encode());end=raw.index(term.encode(),start)
            if include:end+=len(term.encode())
            extracts.append(raw[start:end])
        assert b'\n\n'.join(extracts)+b'\n'==data
    return data
def oracle(build,functions,opt):
    result=[]
    for profile in (0,1):
        code=b"""
#include <stdint.h>
#include <stdbool.h>
#define EINVAL 22
#define __force
typedef uint32_t blk_features_t;
#define IS_ENABLED(n) (n)
#define WARN_ON_ONCE(x) (!!(x))
#define min(a,b) ((a)<(b)?(a):(b))
struct queue_limits {blk_features_t features;unsigned int max_open_zones,max_active_zones,zone_write_granularity,max_zone_append_sectors,logical_block_size,max_hw_zone_append_sectors,chunk_sectors,max_hw_sectors;};
"""+functions+b"""
void original(unsigned int feature,unsigned int opened,unsigned int active,unsigned int gran,unsigned int append,unsigned int logical,unsigned int ha,unsigned int chunk,unsigned int hw,uint64_t *out) {
    struct queue_limits lim={feature?BLK_FEAT_ZONED:0,opened,active,gran,append,logical,ha,chunk,hw};
    out[0]=(uint64_t)(int64_t)blk_validate_zoned_limits(&lim);
    out[1]=lim.zone_write_granularity;
    out[2]=lim.max_zone_append_sectors;
}
"""
        src=build/(str(profile)+opt+'.c');src.write_bytes(code)
        so=build/(str(profile)+opt+'.so')
        flags=['-DCONFIG_BLK_DEV_ZONED='+str(profile)]
        run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',*flags,src,'-o',so])
        f=C.CDLL(str(so)).original
        f.argtypes=[C.c_uint32]*9+[C.POINTER(C.c_uint64)];f.restype=None
        result.append(f)
    return result
def cref(f,row):
    feature,profile,*rest=row;out=(C.c_uint64*3)();f[profile](feature,*rest,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_zone_limits_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(feature,profile,opened,active,gran,append,logical,ha,chunk,hw):
    if not feature:
        return (ERR if opened or active or gran or append else 0),gran,append
    if not profile or (active and opened>active):return ERR,gran,append
    nonzero=[x for x in (ha,min(chunk,hw)) if x]
    return 0,max(gran,logical),min(nonzero) if nonzero else 0
def call(f,row,il=80,ol=24,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<10Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+24:]==orig_o[off+24:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<3Q',now[off:off+24])
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path)
    args=p.parse_args();build=args.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(args.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');_,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    rows=[]
    for feature in (0,1):
        for profile in (0,1):
            for opened,active in ((0,0),(1,0),(0,1),(1,1),(2,1),(U32,0),(0,U32),(U32,U32)):
                for gran,append in ((0,0),(0,1),(1,0),(1,1),(512,1024),(U32,U32)):
                    for logical in (0,1,512,4096,U32):
                        for ha,chunk,hw in ((0,0,0),(1,0,0),(0,1,0),(0,1,1),(1,0,1),(0,512,1024),(512,1024,512),(U32,U32,U32)):
                            rows.append((feature,profile,opened,active,gran,append,logical,ha,chunk,hw))
    rng=random.Random(0xA0E)
    for k in range(15000):
        rows.append((rng.randrange(2),rng.randrange(2),*[rng.choice([0,rng.randrange(1<<32)]) for _ in range(8)]))
    d=H.sha256();original_errors=0;success_rows=0;zero_special=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<13Q',*row,*expected))
        if expected[0]==ERR:
            original_errors+=1
            assert expected[1:]==row[4:6]
        else:
            success_rows+=1
            if row[0] and row[1] and (not row[7] or not min(row[8],row[9])):zero_special+=1
    assert all(v>0 for v in (original_errors,success_rows,zero_special))
    shapes=0
    base=(1,1,1,2,512,0,4096,0,8,16)
    for row in (base,(0,0,0,0,0,0,0,0,0,0)):
        for il in (0,1,79,80,81,96):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(80,24):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j in range(10):
        for val in (1<<(1 if j<2 else 32),U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'nonzoned_fields':(b'clean:bool = bool.and(q01,q23)',b'clean:bool = bool.or(q01,q23)',(0,0,1,0,0,0,0,0,0,0)),
        'configuration':(b'compiled:bool = compare.ne(cc,z0)',b'compiled:bool = compare.eq(cc,z0)',base),
        'open_active_limit':(b'bad:bool = bool.and(limited,exceeds)',b'bad:bool = bool.or(limited,exceeds)',base),
        'granularity_floor':(b'gran:u64 = call(less,el,eg)',b'gran:u64 = call(less,eg,el)',base),
        'zero_special':(b'branch a0 done(b) second(a,b)',b'branch a0 done(a) second(a,b)',base)}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied zoned-limit profile status and field calculation',
       'comparison_rows':len(rows),'source_error_status_rows':original_errors,'source_success_rows':success_rows,'zero_min_special_rows':zero_special,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
