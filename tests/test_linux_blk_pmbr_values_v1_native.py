#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied-memory PMBR classification, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-pmbr-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_pmbr_values_v1.hepta'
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
#include <string.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint64_t sector_t;
typedef int64_t loff_t;
#define __packed __attribute__((packed))
#define le16_to_cpu(x) (x)
#define le32_to_cpu(x) (x)
#define pr_debug(...) ((void)0)
struct block_device {sector_t bd_nr_sectors;};
struct request_queue {struct {unsigned int logical_block_size;} limits;};
struct gendisk {struct block_device *part0;struct request_queue *queue;};
"""+functions+b"""
_Static_assert(sizeof(legacy_mbr)==512,"MBR width");
_Static_assert(offsetof(legacy_mbr,partition_record)==446,"record offset");
_Static_assert(offsetof(gpt_mbr_record,os_type)==4,"type offset");
_Static_assert(offsetof(gpt_mbr_record,starting_lba)==8,"LBA offset");
_Static_assert(offsetof(legacy_mbr,signature)==510,"signature offset");
void original(uint64_t sectors,unsigned int logical,unsigned int present,const unsigned char *copied,uint64_t *out) {
    struct block_device b={sectors};struct request_queue q={{logical}};struct gendisk disk={&b,&q};
    legacy_mbr m;memcpy(&m,copied,512);
    out[0]=last_lba(&disk);
    out[1]=is_pmbr_valid(present?&m:0,sectors);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32,C.c_void_p,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    sectors,logical,present,record=row
    src=C.create_string_buffer(record);out=(C.c_uint64*2)()
    f(sectors,logical,present,src,out);return tuple(out)
PROV='native_linux_div_u64_scalar_v1'
PROV_SOURCE='726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3'
PROV_OBJECT='a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b'
def native(build,compiler,source,label,provider,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',PROV]
    relocation=run(['readelf','-Wr',obj]).decode()
    assert relocation.count('R_X86_64_PLT32')==1 and relocation.count(PROV)==1
    so=build/(label+'.so')
    objects=[obj,provider]
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(list(reversed(objects)) if reverse else objects)])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_pmbr_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(sectors,logical,present,record):
    last=(sectors*512//logical-1)&U64
    if not present or record[510:512]!=b'\x55\xaa':return last,0
    types=[record[446+16*i+4] for i in range(4)]
    starts=[int.from_bytes(record[446+16*i+8:446+16*i+12],'little') for i in range(4)]
    if not any(t==0xee and l==1 for t,l in zip(types,starts)):return last,0
    return last,2 if any(t not in (0,0xee) for t in types) else 1
def call(f,row,il=536,ol=16,skew=0):
    sectors,logical,present,record=row
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<3Q',sectors,logical,present)+record+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+16:]==orig_o[off+16:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def record(types,starts,signature,sizes=(0,0,0,0)):
    r=bytearray(512);r[510:512]=signature.to_bytes(2,'little')
    for j,(t,s,z) in enumerate(zip(types,starts,sizes)):
        i=446+16*j;r[i+4]=t;r[i+8:i+12]=s.to_bytes(4,'little');r[i+12:i+16]=z.to_bytes(4,'little')
    return bytes(r)
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);p.add_argument('--provider',type=Path,required=True)
    args=p.parse_args();build=args.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(args.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();provider_source=args.provider.read_bytes()
    assert sha(provider_source)==PROV_SOURCE
    provider=build/'provider.o';provider2=build/'provider2.o'
    for objp in (provider,provider2):objp.write_bytes(run([str(comp)],input=provider_source,env={'PATH':''}))
    assert provider.read_bytes()==provider2.read_bytes() and sha(provider.read_bytes())==PROV_OBJECT
    f,obj=native(build,comp,source,'cold-a',provider);f2,obj2=native(build,comp,source,'cold-b',provider2,True)
    assert obj.read_bytes()==obj2.read_bytes()
    rows=[];maxsector=((1<<63)-1)//512
    for sector in (0,1,2,511,512,U32,1<<32,maxsector):
        for logical in (1,512,4096,U32):
            for present in (0,1):
                for sig in (0,0xaa55,0x55aa):
                    for j in range(4):
                        for other in (0,0xee,0x83,0xff):
                            for start in (0,1,2,U32):
                                types=[other]*4;types[j]=0xee
                                starts=[0]*4;starts[j]=start
                                rows.append((sector,logical,present,record(types,starts,sig)))
    rng=random.Random(0xAAB2)
    for k in range(10000):
        raw=bytearray(rng.randbytes(512))
        if k%3:
            raw[510:512]=b'\x55\xaa'
            j=rng.randrange(4);raw[446+j*16+4]=0xee;raw[446+j*16+8:446+j*16+12]=(1).to_bytes(4,'little')
        rows.append((rng.randrange(maxsector+1),rng.randrange(1,1<<32),rng.randrange(2),bytes(raw)))
    d=H.sha256();invalid_mbr=0;protective=0;hybrid=0;last_lba_wrap=0
    for k,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        for fn in (f,f2):assert call(fn,row,skew=k%8)==(0,result)
        d.update(struct.pack('<3Q',*row[:3])+row[3]+struct.pack('<2Q',*result))
        invalid_mbr+=int(result[1]==0);protective+=int(result[1]==1);hybrid+=int(result[1]==2)
        last_lba_wrap+=int(result[0]==U64)
    assert all(v>0 for v in (invalid_mbr,protective,hybrid,last_lba_wrap))
    shapes=0
    base=(8,512,1,record([0xee,0,0,0],[1,0,0,0],0xaa55))
    for row in (base,(0,512,0,bytes(512))):
        for il in (0,1,535,536,537,560):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(536,16):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j,vals in ((0,(maxsector+1,U64)),(1,(0,1<<32,U64)),(2,(2,U64))):
        for v in vals:
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'signature':(b'high:u8 = const() {"value":170}',b'high:u8 = const() {"value":169}',base),
        'protective_type':(b'ee:u8 = const() {"value":238}',b'ee:u8 = const() {"value":237}',base),
        'starting_lba':(b'start_valid:bool = compare.eq(start_lba,one)',b'start_valid:bool = compare.ne(start_lba,one)',base),
        'hybrid':(b'new_hybrid:bool = bool.or(rh,hybrid_here)',b'new_hybrid:bool = bool.and(rh,hybrid_here)',(8,512,1,record([0xee,0x83,0,0],[1,0,0,0],0xaa55))),
        'last_lba':(b'last:u64 = int.sub.wrap(count,one0)',b'last:u64 = int.add.wrap(count,one0)',base)}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label,provider)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/'missing.so',obj],capture_output=True)
    assert missing.returncode!=0 and PROV.encode() in missing.stderr
    needle=b'q:u64 = int.div.checked(dividend,d)'
    assert provider_source.count(needle)==2
    badobj=build/'bad-provider.o';badobj.write_bytes(run([str(comp)],input=provider_source.replace(needle,b'q:u64 = int.add.wrap(dividend,d)',1),env={'PATH':''}))
    wrong,_=native(build,comp,source,'wrong-provider',badobj)
    assert call(wrong,base)!=(0,model(*base))
    assert call(wrong,(8,0,1,base[3]))==(ERR,None)
    receipt={'status':'PASS','scope':'pure LP64 copied memory PMBR classification and last-LBA arithmetic',
       'comparison_rows':len(rows),'invalid_mbr_class_rows':invalid_mbr,'protective_rows':protective,'hybrid_rows':hybrid,'last_lba_zero_quotient_wrap_rows':last_lba_wrap,'direct_relocations':1,'missing_provider_link_refused':True,'wrong_provider_numeric_detected':True,'provider_source_sha256':PROV_SOURCE,'provider_object_sha256':PROV_OBJECT,'provider_repository_commit':'ef8a05240f1408792324d1036584e69fb1ed2fb1',
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
