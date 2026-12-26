#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux block status arithmetic, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-status-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_status_values_v1.hepta'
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
typedef uint8_t blk_status_t;
#define __force
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define WARN_ON_ONCE(x) (!!(x))
#define __stringify(x) #x
"""+functions+b"""
_Static_assert(ARRAY_SIZE(blk_errors)==20,"status table size");
void original(uint8_t status,uint32_t errno_bits,uint64_t *out) {
    out[0]=(uint64_t)(int64_t)blk_status_to_errno(status);
    out[1]=errno_to_blk_status((int)errno_bits);
    out[2]=blk_path_error(status);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-sign-compare','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint8,C.c_uint32,C.POINTER(C.c_uint64)];f.restype=None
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
    f=C.CDLL(str(so)).native_linux_blk_status_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
ERRNOS=(0,-95,-110,-28,-67,-121,-52,-61,-84,-12,-5,-78,-11,-16,-109,-75,-19,-62,0,-22)
def model(s,e):
    si=e if e<1<<31 else e-(1<<32)
    errno=ERRNOS[s] if s<len(ERRNOS) else -5
    status=ERRNOS.index(si) if si in ERRNOS else 10
    return errno&U64,status,int(s not in {1,3,5,6,7,8})
def call(f,row,il=16,ol=24,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<2Q',*row)+b'\x61'*64)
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
    rows=[(s,e&U32) for s in range(256) for e in range(-256,257)]
    rng=random.Random(0xB10E)
    for k in range(10000):rows.append((rng.randrange(256),rng.randrange(1<<32)))
    d=H.sha256();hole=0;unknown=0;unmapped=0
    for k,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=k%8)==(0,expected),row
        d.update(struct.pack('<5Q',*row,*expected))
        hole+=int(row[0]==18)
        unknown+=int(row[0]>19)
        unmapped+=int(row[1] not in {x&U32 for x in ERRNOS})
    assert all(v>0 for v in (hole,unknown,unmapped))
    assert call(f,(18,0))==(0,(0,0,1))
    shapes=0
    base=(0,0)
    for row in (base,(255,U32)):
        for il in (0,1,15,16,17,32):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(16,24):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[(256,0),(U64,0),(0,1<<32),(0,U64)]
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'unknown_status':(b'fallback_value:u64 = const() {"value":18446744073709551611}',b'fallback_value:u64 = const() {"value":0}',(255,0)),
        'hole_zero':(b'val18:u64 = const() {"value":0}',b'val18:u64 = const() {"value":1}',(18,0)),
        'zero_first':(b'val0:u64 = const() {"value":0}',b'val0:u64 = const() {"value":18}',(0,0)),
        'unknown_errno':(b'fallback_value:u64 = const() {"value":10}',b'fallback_value:u64 = const() {"value":0}',(0,1234)),
        'path_predicate':(b'branch match0 no() check1(p0)',b'branch match0 yes() check1(p0)',(1,0))}
    # The zero-first branch appears in both typed lookup functions;
    # target the errno->status helper only, preserving other code.
    detected=[]
    for label,(old,new,row) in muts.items():
        if label=='zero_first':
            cut=source.index(b'fn bs_from_errno')
            assert source[cut:].count(old)==1
            mutated=source[:cut]+source[cut:].replace(old,new)
        else:
            assert source.count(old)==1
            mutated=source.replace(old,new)
        mut,_=native(build,comp,mutated,'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 block errno/status mapping and path predicate values',
       'comparison_rows':len(rows),'sparse_slot_18_rows':hole,'out_of_table_status_rows':unknown,'unmapped_errno_rows':unmapped,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
