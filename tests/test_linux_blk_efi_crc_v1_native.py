#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic IEEE CRC arithmetic only; no actual disk or metadata."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
import zlib
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-efi-crc-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_efi_crc_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U32=(1<<32)-1
ERR=(1<<64)-22
PROV='native_linux_blk_crc32_le_byte_scalar_v1'
PROV_SRC=ROOT/'src/linux_blk_crc32_le_byte_scalar_v1.hepta'
PSHA='8f7a3610827c5d93cb7dc2c8716be076479070448a96e0ecbfb6990369cfc20e'
OSHA='1b2c4f5ee1371b287f2c2ffad10d6e5bbf6ceda15106d31ac0f9b711d5680e53'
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
typedef uint32_t u32;
typedef uint8_t u8;
typedef uint64_t u64;
#define __maybe_unused __attribute__((unused))
"""+functions+b"""
void original_table(u32 *out) {crc32init_le();for(unsigned int i=0;i<256;i++)out[i]=crc32table_le[i];}
void original(u32 seed,const unsigned char *p,size_t n,u64 *out) {
  out[0]=crc32_le(seed,p,n);out[1]=efi_crc32(p,n);
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    lib=C.CDLL(str(so));table=(C.c_uint32*256)();t=lib.original_table;t.argtypes=[C.POINTER(C.c_uint32)];t.restype=None;t(table)
    f=lib.original;f.argtypes=[C.c_uint32,C.c_void_p,C.c_size_t,C.POINTER(C.c_uint64)];f.restype=None
    return f,tuple(table)
def cref(f,row):
    seed,data=row;b=(C.c_ubyte*len(data)).from_buffer_copy(data);out=(C.c_uint64*2)()
    f(seed,b,len(data),out);return tuple(out)
def native(build,compiler,source,label,provider,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',PROV]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(PROV)==2
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([provider,obj] if reverse else [obj,provider])])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    lib=C.CDLL(str(so));f=lib.native_linux_blk_efi_crc_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    scalar=getattr(lib,PROV);scalar.argtypes=[C.c_uint32,C.c_uint8];scalar.restype=C.c_uint32
    return f,obj,scalar
def call(f,row,il=None,ol=16,skew=0):
    seed,data=row;off=24+skew;raw=struct.pack('<Q',seed)+data
    i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*600)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+16:]==oo[off+16:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def raw_reference(seed,data):
    return zlib.crc32(data,seed^U32)^U32
def model(seed,data):
    return raw_reference(seed,data),zlib.crc32(data)
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();provider_source=PROV_SRC.read_bytes();assert sha(provider_source)==PSHA
    po=build/'provider.o';po2=build/'provider2.o'
    for path in (po,po2):path.write_bytes(run([comp],input=provider_source,env={'PATH':''}))
    assert po.read_bytes()==po2.read_bytes() and sha(po.read_bytes())==OSHA
    f,obj,scalar=native(build,comp,source,'cold-a',po);g,obj2,scalar2=native(build,comp,source,'cold-b',po2,True)
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    profiles=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    cs=[f for f,_ in profiles];table_ref=tuple(raw_reference(0,bytes([v])) for v in range(256))
    assert all(t==table_ref for _,t in profiles)
    table_sha=sha(struct.pack('<256I',*table_ref))
    rng=random.Random(0xC322);seeds=(0,1,2,0x80000000,0x12345678,U32-1,U32)
    rows=[(seed,bytes([b])) for seed in seeds for b in range(256)]
    rows.extend((seed,data) for seed in seeds for data in (b'',b'123456789',bytes(512),bytes([255])*512,bytes(range(256)),bytes(range(255,-1,-1))))
    for length in range(513):rows.append((rng.randrange(1<<32),rng.randbytes(length)))
    rows.extend((rng.randrange(1<<32),rng.randbytes(rng.randrange(513))) for _ in range(4000))
    d=H.sha256();stats={'empty':0,'max_length':0,'seed_nonzero':0,'raw_high_bit':0}
    for idx,row in enumerate(rows):
        expected=model(*row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,expected),row
        seed,data=row;d.update(struct.pack('<QQ',seed,len(data))+data+struct.pack('<2Q',*expected))
        stats['empty']+=len(data)==0;stats['max_length']+=len(data)==512
        stats['seed_nonzero']+=seed!=0;stats['raw_high_bit']+=bool(expected[0]&1<<31)
    assert all(stats.values()),stats
    assert call(f,(U32,b'123456789'))==(0,(0x340bc6d9,0xcbf43926))
    direct=0
    for seed in (*seeds,*[rng.randrange(1<<32) for _ in range(30)]):
        for octet in range(256):
            result=raw_reference(seed,bytes([octet]))
            assert scalar(seed,octet)==scalar2(seed,octet)==result
            direct+=2
    chains=0
    for data in (b'',b'123456789',bytes(range(256)),rng.randbytes(512)):
        for pos in range(len(data)+1):
            seed=rng.randrange(1<<32)
            _,a1=call(f,(seed,data[:pos]));_,a2=call(g,(a1[0],data[pos:]))
            assert a2[0]==model(seed,data)[0]
            chains+=1
    base=(0,b'123456789');shapes=0
    for row in (base,(U32,bytes(512))):
        for il in (0,1,7,8+len(row[1]),521,600):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(8+len(row[1]),16):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[(1<<32,b''),((1<<64)-1,b'abc')]
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'efi_initial':(b'mask:u32 = const() {"value":4294967295}',b'mask:u32 = const() {"value":0}',base),
      'efi_final':(b'bit.xor(efi64,max64)',b'bit.or(efi64,max64)',base),
      'raw_seed':(b'call(sc,octet)',b'call(se,octet)',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_,_=native(build,comp,source.replace(old,new),'mut-'+name,po)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/'missing.so',obj],capture_output=True)
    assert miss.returncode!=0 and PROV.encode() in miss.stderr
    old=b'const() {"value":3988292384}'
    bad=build/'bad-crc-provider.o';bad.write_bytes(run([comp],input=provider_source.replace(old,b'const() {"value":3988292385}'),env={'PATH':''}))
    wrong,_,_=native(build,comp,source,'wrong-provider',bad);assert call(wrong,base)!=(0,model(*base));assert call(wrong,(1,b''))==(0,model(1,b''))
    type_bad=source.replace(b'(u32,u8) -> (u32)',b'(u32,u32) -> (u32)',1)
    refusal=S.run([comp],input=type_bad,env={'PATH':''},capture_output=True)
    assert refusal.returncode!=0 and not refusal.stdout
    receipt={'status':'PASS','scope':'synthetic IEEE CRC numeric arithmetic only','comparison_rows':len(rows),**stats,
      'provider_source_sha256':PSHA,'provider_object_sha256':OSHA,'typed_provider_direct_calls':direct,'table_entries':256,'original_table_sha256':table_sha,'incremental_chains':chains,'direct_relocations':2,'missing_provider_link_refused':True,'wrong_provider_numeric_detected':True,'typed_mismatch_refused':True,'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
