#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied I/O cost scaling, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-iocost-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_iocost_values_v1.hepta'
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
    weight,rest=functions.split(b'\n\n',1)
    code=b"""
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
enum {
"""+weight+b"""
};
"""+rest+b"""
void original(uint64_t absolute,uint64_t cost,uint32_t weight,uint64_t *out) {
    out[0]=abs_cost_to_cost(absolute,weight);
    out[1]=cost_to_abs_cost(cost,weight);
    out[2]=cost_to_abs_cost(out[0],weight);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*3)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_iocost_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(a,c,w):
    rounded=lambda n,d:((n+d-1)&U64)//d
    first=rounded(a*65536,w)
    return first,rounded(c*w,65536),rounded(first*w,65536)
def call(f,row,il=24,ol=24,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<3Q',*row)+b'\x61'*64)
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
    edge=[0,1,2,65534,65535,65536,65537,1<<31,U32,1<<32,(1<<48)-1,1<<48,1<<63,U64-1,U64]
    weights=[1,2,3,7,65535,65536,65537,U32-1,U32]
    rows=[(a,c,w) for a in edge for c in edge for w in weights]
    # Sweep all positive u16 weights against edge round-up witnesses.
    rows.extend((k,65536-k,k) for k in range(1,65536))
    rng=random.Random(0x10C057)
    for _ in range(10000):rows.append((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1,1<<32)))
    d=H.sha256();product_wrap=0;rounding_wrap=0;composed_drift=0
    # Confirm real unsigned hardware division in the admitted cold object.
    disasm=run(['objdump','-d',obj]).decode()
    assert any('div ' in line and '%rcx' in line for line in disasm.splitlines())
    for k,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<6Q',*row,*result))
        a0,c0,w=row
        product_wrap+=int(a0*65536>U64 or c0*w>U64)
        rounding_wrap+=int(((a0*65536)&U64)+w-1>U64 or ((c0*w)&U64)+65535>U64)
        composed_drift+=int(result[2]!=a0)
    assert all(v>0 for v in (product_wrap,rounding_wrap,composed_drift))
    shapes=0
    for row in ((0,0,1),(U64,U64,U32)):
        for il in (0,1,23,24,25,32):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(24,24):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[(0,0,0),(U64,U64,0),(0,0,1<<32),(0,0,U64)]
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'scale_weight':(b'weight_one:u64 = const() {"value":65536}',b'weight_one:u64 = const() {"value":65535}',(1,1,1)),
        'ceil_numerator':(b'numerator:u64 = int.sub.wrap(sum,one)',b'numerator:u64 = int.add.wrap(sum,one)',(1,1,1)),
        'scale_product':(b'to_cost:u64 = int.mul.wrap(ea,weight_one)',b'to_cost:u64 = int.add.wrap(ea,weight_one)',(2,1,1)),
        'inverse_product':(b'to_abs:u64 = int.mul.wrap(ec,ew)',b'to_abs:u64 = int.add.wrap(ec,ew)',(1,65536,3)),
        'compose':(b'composed_product:u64 = int.mul.wrap(scaled,ew)',b'composed_product:u64 = int.add.wrap(scaled,ew)',(65536,1,2))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied cost scaling arithmetic',
       'comparison_rows':len(rows),'u64_product_wrap_rows':product_wrap,'u64_ceil_add_wrap_rows':rounding_wrap,'composed_nonidentity_rows':composed_drift,'positive_u16_weight_sweep':65535,'actual_unsigned_machine_div':True,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
