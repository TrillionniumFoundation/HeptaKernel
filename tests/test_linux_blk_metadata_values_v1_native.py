#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux block metadata lengths, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-metadata-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_metadata_values_v1.hepta'
PIN = 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
ERR = (1<<64)-22
U32 = (1<<32)-1
U64 = (1<<64)-1
def sha(data): return H.sha256(data).hexdigest()
def ident(data):
    return {'bytes':len(data),'sha256':sha(data),'git_blob_sha1':H.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()}
def run(cmd,**kw): return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    data=[]
    for fixture in lock['fixtures']:
        raw=(ROOT/fixture['path']).read_bytes()
        assert ident(raw)=={k:v for k,v in fixture.items() if k!='path'}
        data.append(raw)
    if original:
        for f,want in lock['upstream'].items():
            assert ident((original/Path(f).name).read_bytes())==want
        raw=(original/'blk-integrity.h').read_bytes()
        for idx,expected in enumerate(data):
            extracts=[]
            for sig in lock['source_signatures']:
                token=sig.encode();starts=[i for i in range(len(raw)) if raw.startswith(token,i)]
                assert len(starts)==2
                st=starts[idx];end=raw.index(b'\n}',st)+2;extracts.append(raw[st:end])
            assert b'\n\n'.join(extracts)+b'\n'==expected
        hdr=(original/'blkdev.h').read_bytes()
        for field in (b'metadata_size',b'interval_exp'):
            assert any(b'unsigned char' in line and field in line for line in hdr.splitlines())
    return data
def oracle(build,functions,opt):
    result=[]
    for name,func in zip(('enabled','disabled'),functions):
        code=b"""
#include <stdint.h>
struct blk_integrity {unsigned char interval_exp,metadata_size;};
"""+func+b"""
void original(unsigned int sectors,unsigned char exp,unsigned char metadata,uint64_t *out) {
    struct blk_integrity bi={exp,metadata};
    out[0]=bio_integrity_intervals(&bi,sectors);
    out[1]=bio_integrity_bytes(&bi,sectors);
}
"""
        src=build/(name+opt+'.c');src.write_bytes(code)
        so=build/(name+opt+'.so')
        # Original disabled functions intentionally do not consume parameters.
        run(['gcc','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-'+opt,'-fPIC','-shared',src,'-o',so])
        f=C.CDLL(str(so)).original
        f.argtypes=[C.c_uint32,C.c_uint8,C.c_uint8,C.POINTER(C.c_uint64)];f.restype=None
        result.append(f)
    return result
def cref(f,row):
    s,e,m,enabled=row;out=(C.c_uint64*2)();f[0 if enabled else 1](s,e,m,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_metadata_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,e,m,enabled):
    if not enabled:return 0,0
    if not 9<=e<=40:return None
    intervals=s//(1<<(e-9))
    return intervals,intervals*m&U32
def call(f,row,il=32,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<4Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+16:]==orig_o[off+16:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(a.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');_,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    rows=[]
    values=[0,1,2,7,8,511,512,513,(1<<16)-1,1<<16,(1<<31)-1,1<<31,U32-1,U32]
    for exp in range(256):
        for sectors in values:
            for m in (0,1,7,8,9,64,128,254,255):
                for profile in (0,1):
                    rows.append((sectors,exp,m,profile))
    rng=random.Random(0xDA7A)
    for _ in range(10000):
        rows.append((rng.randrange(1<<32),rng.randrange(256),rng.randrange(256),rng.randrange(2)))
    d=H.sha256();wraps=0;disabled=0;shift_refuse=0;valid_rows=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        if expected is None:
            assert call(f,row,skew=idx%8)==(ERR,None)
            shift_refuse+=1;continue
        valid_rows+=1
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<6Q',*row,*expected))
        wraps+=int(expected[0]*row[2]>U32)
        disabled+=int(not row[3])
    assert all(v>0 for v in (wraps,disabled,shift_refuse))
    shapes=0
    base=(0,9,8,1)
    for row in (base,(U32,9,255,1)):
        for il in (0,1,31,32,33,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(32,16):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j,width in ((0,32),(1,8),(2,8),(3,1)):
        for val in (1<<width,U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):
        assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'exp_base':(b'shift:u64 = int.sub.wrap(ee,nine)',b'shift:u64 = int.add.wrap(ee,nine)',(512,9,8,1)),
        'byte_wrap':(b'bytes:u64 = bit.and(wide,mask)',b'bytes:u64 = bit.or(wide,mask)',(U32,9,255,1)),
        'metadata_multiplier':(b'wide:u64 = int.mul.wrap(intervals,em)',b'wide:u64 = int.add.wrap(intervals,em)',(8,9,8,1)),
        'disabled_profile':(b'branch inactive write(so,zero,zero) active(so,ss,se,sm)',b'branch inactive active(so,ss,se,sm) write(so,zero,zero)',(8,9,8,0)),
        'upper_shift_limit':(b'high:bool = compare.le(ae,maximum)',b'high:bool = compare.lt(ae,maximum)',(U32,40,8,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 metadata byte-count conversion, enabled/disabled compile profiles',
       'comparison_rows':valid_rows,'undefined_shift_refusals':shift_refuse,'u32_product_wrap_rows':wraps,'disabled_profile_rows':disabled,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(a.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
