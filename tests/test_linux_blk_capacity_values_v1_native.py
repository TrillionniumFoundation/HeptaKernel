#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux block capacity, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-capacity-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_capacity_values_v1.hepta'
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
#include <sys/types.h>
typedef uint64_t sector_t;
typedef uint64_t u64;
typedef int64_t loff_t;
#define EINVAL 22
#define CONFIG_PAGE_SHIFT 12
#define _AC(v,t) v##t
#define is_power_of_2(n) ((n)!=0 && ((n)&((n)-1))==0)
struct block_device {sector_t bd_nr_sectors;};
struct super_block {unsigned char s_blocksize_bits;struct block_device *s_bdev;};
"""+functions+b"""
void original(uint64_t s,unsigned char bits,unsigned long size,uint64_t *out) {
    struct block_device b={s};struct super_block sb={bits,&b};
    out[0]=bdev_nr_bytes(&b);
    out[1]=sb_bdev_nr_blocks(&sb);
    out[2]=(uint64_t)(int64_t)blk_validate_block_size(size);
}
"""
        src=build/(str(profile)+opt+'.c');src.write_bytes(code)
        so=build/(str(profile)+opt+'.so')
        flags=['-DCONFIG_TRANSPARENT_HUGEPAGE=1'] if profile else []
        run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',*flags,src,'-o',so])
        f=C.CDLL(str(so)).original
        f.argtypes=[C.c_uint64,C.c_uint8,C.c_uint64,C.POINTER(C.c_uint64)];f.restype=None
        result.append(f)
    return result
def cref(f,row):
    s,b,size,profile=row;out=(C.c_uint64*3)();f[profile](s,b,size,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_capacity_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,b,size,profile):
    return s*512,s//(1<<(b-9)),0 if 512<=size<=(65536 if profile else 4096) and size&(size-1)==0 else ERR
def call(f,row,il=32,ol=24,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<4Q',*row)+b'\x61'*64)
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
    maxsector=((1<<63)-1)//512
    rows=[]
    sizes=sorted({0,1,511,512,513,U64}|{x for k in range(9,18) for x in ((1<<k)-1,1<<k,(1<<k)+1)})
    for b in range(9,73):
        for s in sorted({0,1,511,512,513,U32,U32+1,maxsector-1,maxsector}):
            for size in sizes:
                for profile in (0,1):rows.append((s,b,size,profile))
    rng=random.Random(0xBCA9)
    for _ in range(10000):
        rows.append((rng.randrange(maxsector+1),rng.randrange(9,73),rng.randrange(1<<64),rng.randrange(2)))
    d=H.sha256();valid_status=0;invalid_status=0;thp_only=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<7Q',*row,*expected))
        valid_status+=int(expected[2]==0)
        invalid_status+=int(expected[2]==ERR)
        thp_only+=int(row[3]==1 and expected[2]==0 and row[2]>4096)
    assert all(v>0 for v in (valid_status,invalid_status,thp_only))
    shapes=0
    base=(0,9,512,0)
    for row in (base,(maxsector,72,65536,1)):
        for il in (0,1,31,32,33,64):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(32,24):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[(maxsector+1,9,512,0),(U64,9,512,0),(0,8,512,0),(0,73,512,0),(0,U64,512,0),(0,9,512,2),(0,9,512,U64)]
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'sector_bytes':(b'bytes:u64 = int.shl.checked(es,nine)',b'bytes:u64 = int.shr.checked(es,nine)',(1,9,512,0)),
        'blocks_shift':(b'shift:u64 = int.sub.wrap(eb,nine)',b'shift:u64 = int.add.wrap(eb,nine)',(512,9,512,0)),
        'thp_cap':(b'maxlarge:u64 = const() {"value":65536}',b'maxlarge:u64 = const() {"value":32768}',(0,9,65536,1)),
        'non_thp_cap':(b'maxsmall:u64 = const() {"value":4096}',b'maxsmall:u64 = const() {"value":8192}',(0,9,8192,0)),
        'power2':(b'pow2:bool = compare.eq(part,z)',b'pow2:bool = compare.ne(part,z)',(0,9,513,0))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 capacity and block-size conversion, two compile profiles',
       'comparison_rows':len(rows),'valid_blocksize_status_rows':valid_status,'original_invalid_status_rows':invalid_status,'thp_only_valid_rows':thp_only,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
