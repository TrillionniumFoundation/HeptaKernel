#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied MSDOS records, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-msdos-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_msdos_values_v1.hepta'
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
            raw=(original/lock['source_basenames'][name]).read_bytes()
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
#include <stddef.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint32_t __le32;
typedef uint64_t sector_t;
#define __packed __attribute__((packed))
#define __always_unused __attribute__((unused))
#define __unqual_scalar_typeof(x) __typeof__(x)
#define le32_to_cpu(x) (x)
"""+functions+b"""
_Static_assert(sizeof(struct msdos_partition)==16,"entry size");
_Static_assert(offsetof(struct msdos_partition,sys_ind)==4,"type offset");
_Static_assert(offsetof(struct msdos_partition,start_sect)==8,"start offset");
_Static_assert(offsetof(struct msdos_partition,nr_sects)==12,"length offset");
void original(const unsigned char *copied,uint64_t *out) {
    struct msdos_partition *p=(struct msdos_partition *)copied;
    out[0]=start_sect(p);out[1]=nr_sects(p);out[2]=is_extended_partition(p);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-address-of-packed-member','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_void_p,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row,skew=0):
    inp=C.create_string_buffer(b'\x81'*skew+row+b'\x61'*32);out=(C.c_uint64*3)()
    f(C.addressof(inp)+skew,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_msdos_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(row):
    return int.from_bytes(row[8:12],'little'),int.from_bytes(row[12:16],'little'),int(row[4] in (5,15,133))
def call(f,row,il=16,ol=24,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+row+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+24:]==orig_o[off+24:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<3Q',now[off:off+24])
def record(t,start,count):
    r=bytearray(16);r[4]=t;r[8:12]=start.to_bytes(4,'little');r[12:16]=count.to_bytes(4,'little');return bytes(r)
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path)
    args=p.parse_args();build=args.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(args.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');_,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    edge=[0,1,2,255,256,65535,65536,1<<31,U32-1,U32]
    rows=[record(t,s,c) for t in range(256) for s in edge for c in edge]
    rng=random.Random(0xD05)
    for _ in range(10000):rows.append(rng.randbytes(16))
    d=H.sha256();extended=0;high_sector=0
    for k,row in enumerate(rows):
        result=model(row)
        assert all(cref(c,row,k%8)==result for c in cs),row
        assert call(f,row,skew=k%8)==(0,result),row
        d.update(row+struct.pack('<3Q',*result))
        extended+=result[2]
        high_sector+=int(result[0]>=1<<31 or result[1]>=1<<31)
    assert extended>0 and high_sector>0
    shapes=0
    for row in (bytes(16),b'\xff'*16):
        for il in (0,1,15,16,17,32):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(16,24):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    muts={
        'start_offset':(b'start_offset:u64 = const() {"value":8}',b'start_offset:u64 = const() {"value":12}',record(0,1,2)),
        'length_offset':(b'len_offset:u64 = const() {"value":12}',b'len_offset:u64 = const() {"value":8}',record(0,1,2)),
        'DOS_type':(b'dos:u8 = const() {"value":5}',b'dos:u8 = const() {"value":6}',record(5,0,0)),
        'WIN98_type':(b'win:u8 = const() {"value":15}',b'win:u8 = const() {"value":16}',record(15,0,0)),
        'LINUX_type':(b'linux:u8 = const() {"value":133}',b'linux:u8 = const() {"value":132}',record(133,0,0))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied MSDOS record numeric accessors',
       'comparison_rows':len(rows),'extended_type_rows':extended,'high_u32_sector_rows':high_sector,'all_256_type_values':True,
       'shape_refusals':shapes,'domain_refusals':0,'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
