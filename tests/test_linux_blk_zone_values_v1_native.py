#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux block zone geometry, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-zone-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_zone_values_v1.hepta'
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
typedef uint64_t sector_t;
typedef uint32_t blk_features_t;
#define __force
#define CONFIG_BLK_DEV_ZONED 1
#define IS_ENABLED(n) (n)
#define ilog2(n) (31-__builtin_clz(n))
struct request_queue {struct {unsigned int chunk_sectors;blk_features_t features;} limits;};
struct gendisk;
struct block_device {sector_t bd_nr_sectors;struct gendisk *bd_disk;};
struct gendisk {struct request_queue *queue;struct block_device *part0;unsigned int zone_capacity,last_zone_capacity;};
struct bio {struct block_device *bi_bdev;struct {sector_t bi_sector;unsigned int bi_size;} bi_iter;};
"""+functions+b"""
void original(uint64_t s,unsigned int c,uint64_t cap,unsigned int zc,unsigned int lc,unsigned int size,unsigned int zoned,uint64_t *out) {
    struct request_queue q={{c,zoned?BLK_FEAT_ZONED:0}};
    struct gendisk disk={&q,0,zc,lc};
    struct block_device b={cap,&disk};disk.part0=&b;
    struct bio bio={&b,{s,size}};
    out[0]=disk_zone_no(&disk,s);
    out[1]=disk_zone_capacity(&disk,s);
    out[2]=bio_straddles_zones(&bio);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint64]+[C.c_uint32]*4+[C.POINTER(C.c_uint64)]
    f.restype=None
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
    f=C.CDLL(str(so)).native_linux_blk_zone_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(s,c,cap,zc,last,size,zoned):
    chosen=last if ((s+c)&U64)>=cap else zc
    if not zoned:return 0,chosen,0
    shift=c.bit_length()-1
    zone=(s>>shift)&U32
    endzone=(((s+size//512-1)&U64)>>shift)&U32
    return zone,chosen,int(size//512!=0 and zone!=endzone)
def call(f,row,il=56,ol=24,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<7Q',*row)+b'\x61'*64)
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
    chunks=[0,1,2,3,4,5,7,8,9,511,512,513,1<<31,U32]
    positions=[0,1,511,512,513,U32,U32+1,U64-1,U64]
    sizes=[0,1,511,512,513,4096,U32]
    for c in chunks:
        for s in sorted(set(positions+[max(c-1,0),c,c+1])):
            for cap in sorted(set([0,1,s,(s+c)&U64,(s+c+1)&U64,U64])):
                for size in sizes:
                    for zoned in (0,1):
                        if c or not zoned:rows.append((s,c,cap,13,7,size,zoned))
    rng=random.Random(0x20AE)
    for _ in range(15000):
        rows.append((rng.randrange(1<<64),rng.randrange(1,1<<32),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(2)))
    d=H.sha256();cap_wrap=0;endpoint_wrap=0;zone_narrow=0;inactive=0
    for idx,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<10Q',*row,*expected))
        s,c,cap,zc,last,size,zoned=row
        cap_wrap+=int(s+c>U64)
        endpoint_wrap+=int(zoned!=0 and size//512!=0 and s+size//512-1>U64)
        zone_narrow+=int(zoned!=0 and (s>>(c.bit_length()-1))>U32)
        inactive+=int(zoned==0)
    assert all(v>0 for v in (cap_wrap,endpoint_wrap,zone_narrow,inactive))
    shapes=0
    base=(0,512,4096,512,128,512,1)
    for row in (base,(U64,U32,U64,U32,U32,U32,1)):
        for il in (0,1,55,56,57,72):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(56,24):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[(0,0,0,0,0,0,1),(0,1,0,0,0,0,2)]
    for j in (1,3,4,5):
        for val in (1<<32,U64):
            row=list(base);row[j]=val;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):
        assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'capacity_equality':(b'lastzone:bool = compare.le(cap,sum)',b'lastzone:bool = compare.lt(cap,sum)',(3,5,8,13,7,0,1)),
        'zone_narrow':(b'zone:u64 = bit.and(zonewide,m)',b'zone:u64 = bit.or(zonewide,m)',(0,1,5,13,7,0,1)),
        'empty_bio':(b'branch empty write(ao,zone,acap,z) straddle(ao,as,ab,shift,zone,acap)',b'branch empty straddle(ao,as,ab,shift,zone,acap) write(ao,zone,acap,z)',(1,1,5,13,7,0,1)),
        'end_minus_one':(b'endminus:u64 = int.sub.wrap(end,one0)',b'endminus:u64 = int.add.wrap(end,one0)',(0,8,16,13,7,4096,1)),
        'log_count':(b'count:u64 = int.add.wrap(sc,o)',b'count:u64 = bit.and(sc,o)',(2,2,16,13,7,0,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 zoned-config scalar geometry',
       'comparison_rows':len(rows),'u64_capacity_wrap_rows':cap_wrap,'u64_endpoint_wrap_rows':endpoint_wrap,'u32_zone_narrow_rows':zone_narrow,'inactive_rows':inactive,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
