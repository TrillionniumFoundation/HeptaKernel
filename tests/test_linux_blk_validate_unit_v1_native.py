#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied numeric unit validation, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-validate-unit-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_validate_unit_v1.hepta'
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
    code=b"""
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
#define CONFIG_PAGE_SHIFT 12
#define _AC(v,t) v##t
#define __force
typedef uint32_t blk_features_t;
#define min(a,b) ((a)<(b)?(a):(b))
#define WARN_ON_ONCE(x) (!!(x))
#define fls_long(n) (64-__builtin_clzl(n))
#define ilog2(n) (fls_long(n)-1)
struct queue_limits {
    unsigned short max_segments;
    unsigned int logical_block_size,max_hw_sectors,atomic_write_hw_max,atomic_write_hw_unit_min,atomic_write_hw_unit_max,atomic_write_hw_boundary,chunk_sectors;
    blk_features_t features;
    unsigned int atomic_write_max_sectors,atomic_write_unit_min,atomic_write_unit_max,atomic_write_boundary_sectors;
};
"""+functions+b"""
void original(unsigned short seg,unsigned int lbs,unsigned int hw,unsigned int am,unsigned int amin,unsigned int amax,unsigned int ab,unsigned int chunk,unsigned int feature,uint64_t *out) {
    struct queue_limits lim={seg,lbs,hw,am,amin,amax,ab,chunk,feature?BLK_FEAT_ATOMIC_WRITES:0,1,2,3,4};
    blk_validate_atomic_write_limits(&lim);
    out[0]=lim.atomic_write_max_sectors;
    out[1]=lim.atomic_write_unit_min;
    out[2]=lim.atomic_write_unit_max;
    out[3]=lim.atomic_write_boundary_sectors;
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint16]+[C.c_uint32]*8+[C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*4)();f(*row,out);return tuple(out)
PROVIDERS=[
 ('src/linux_blk_stack_scalar_providers_v1.hepta','validation/native-linux-blk-stack-direct-values-v1-20261224/receipt.json'),
 ('src/linux_blk_guaranteed_bytes_scalar_v1.hepta','validation/native-linux-blk-unit-direct-values-v1-20261224/receipt.json')]
SYMS=('native_linux_blk_boundaries_compatible_scalar_v1','native_linux_blk_guaranteed_bytes_scalar_v1')
def build_providers(build,compiler):
    paths=[]
    for ix,(source,receipt) in enumerate(PROVIDERS):
        src=(ROOT/source).read_bytes();proof=json.loads((ROOT/receipt).read_text())
        assert sha(src)==proof['provider_source_sha256']
        obj=build/('provider-'+str(ix)+'.o')
        obj.write_bytes(run([str(compiler)],input=src,env={'PATH':''}))
        assert sha(obj.read_bytes())==proof['provider_object_sha256']
        assert not run(['nm','-u',obj]).strip()
        paths.append(obj)
    return paths
def native(build,compiler,source,label,providers,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',SYMS[0],'U',SYMS[1]]
    relocation=run(['readelf','-Wr',obj]).decode()
    assert relocation.count('R_X86_64_PLT32')==2 and all(relocation.count(x)==1 for x in SYMS)
    so=build/(label+'.so')
    objects=[obj,*providers]
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(list(reversed(objects)) if reverse else objects)])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_validate_unit_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(seg,lbs,hw,am,amin,amax,ab,chunk,feature):
    pow2=lambda x:x>0 and x.bit_count()==1
    if not feature or am in (0,U32) or not pow2(amin) or not pow2(amax) or amin>amax or amax>am or (chunk and am//512>chunk):
        return (0,0,0,0)
    boundary=ab//512
    if boundary and (am>ab or (chunk and max(chunk,boundary)%min(chunk,boundary)) or not pow2(boundary)):
        return (0,0,0,0)
    n=min(seg,256);guaranteed=(min(n,2)*lbs+max(0,n-2)*4096)&U32
    extent=min(guaranteed,(hw*512)&U32)
    if not extent:return None
    u=1<<(extent.bit_length()-1)
    return min(am//512,hw),min(amin,u),min(amax,u),ab//512
def call(f,row,il=72,ol=32,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<9Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+32:]==orig_o[off+32:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<4Q',now[off:off+32])
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path)
    args=p.parse_args();build=args.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(args.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();providers=build_providers(build,comp)
    f,obj=native(build,comp,source,'cold-a',providers);f2,obj2=native(build,comp,source,'cold-b',providers,True)
    assert obj.read_bytes()==obj2.read_bytes()
    rows=[]
    for seg in (0,1,2,3,256,65535):
        for hw in (0,1,8,128,8388608,U32):
            for am in (0,1,511,512,4096,65536,U32):
                for amin,amax in ((0,0),(1,1),(3,4),(512,512),(512,4096),(4096,512),(1<<31,1<<31)):
                    for ab,chunk in ((0,0),(1,0),(511,0),(512,1),(1024,3),(4096,8),(65536,64),(U32,U32)):
                        for feature in (0,1):
                            rows.append((seg,512,hw,am,amin,amax,ab,chunk,feature))
    rng=random.Random(0xDA11D)
    for k in range(10000):
        seg=rng.randrange(1,65536);hw=rng.randrange(1,1<<20);amin=1<<rng.randrange(0,13);amax=1<<rng.randrange(amin.bit_length()-1,16)
        am=max(amax,512)*rng.randrange(1,8);ab=1<<rng.randrange(9,19);chunk=ab//512
        rows.append((seg,4096,hw,am,amin,amax,ab,chunk,1))
    d=H.sha256();valid_rows=0;unsupported=0;undefined=0
    for k,row in enumerate(rows):
        result=model(*row)
        if result is None:
            for fn in (f,f2):assert call(fn,row,skew=k%8)==(ERR,None)
            undefined+=1;continue
        assert all(cref(c,row)==result for c in cs),row
        for fn in (f,f2):assert call(fn,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<13Q',*row,*result));valid_rows+=1
        unsupported+=int(result==(0,0,0,0))
    assert valid_rows>unsupported>0 and undefined>0
    shapes=0
    base=(1,512,8,4096,512,4096,4096,8,1)
    for row in (base,(0,0,0,0,0,0,0,0,0)):
        for il in (0,1,71,72,73,96):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(72,32):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j in range(9):
        for val in (1<<(16 if j==0 else 1 if j==8 else 32),U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'feature':(b'eligible:bool = bool.and(f,maxok)',b'eligible:bool = bool.or(f,maxok)',(1,512,8,4096,512,4096,4096,8,0)),
        'min_pow2':(b'minpow:bool = call(umin) {"function":"vu_pow2"}',b'minpow:bool = call(umax) {"function":"vu_pow2"}',(1,512,8,4096,3,4096,4096,8,1)),
        'chunk_limit':(b'bad:bool = bool.and(chunk_set,greater)',b'bad:bool = bool.or(chunk_set,greater)',base),
        'boundary_compatible':(b'compat:bool = compare.eq(compatible_raw,one0)',b'compat:bool = compare.ne(compatible_raw,one0)',base),
        'boundary_floor':(b'power:bool = call(qsec) {"function":"vu_pow2"}',b'power:bool = compare.eq(qsec,qsec)',(1,512,8,1024,512,1024,1536,3,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label,providers)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    # Omit each separately required provider from a genuine ordinary link.
    link_refusals=0
    for omit in range(2):
        p=[x for i,x in enumerate(providers) if i!=omit]
        r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/('missing-'+str(omit)+'.so'),obj,*p],capture_output=True)
        assert r.returncode!=0 and any(sym.encode() in r.stderr for sym in SYMS)
        link_refusals+=1
    receipt={'status':'PASS','scope':'pure LP64 copied numeric unit limit validation chained to exact ordinary providers',
       'comparison_rows':valid_rows,'undefined_zero_extent_refusals':undefined,'source_zero_result_rows':unsupported,'direct_relocations':2,'missing_provider_link_refusals':link_refusals,'provider_object_sha256':[sha(x.read_bytes()) for x in providers],
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
