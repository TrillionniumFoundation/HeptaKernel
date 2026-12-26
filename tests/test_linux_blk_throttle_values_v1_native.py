#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied numeric throttle calculations, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-throttle-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_throttle_values_v1.hepta'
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
HZ=[100,250,300,1000]
def oracle(build,functions,opt):
    result={}
    for hz in HZ:
        code=b"""
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint32_t blk_opf_t;
#define __force
#define unlikely(x) (x)
struct bio {blk_opf_t bi_opf;struct {unsigned int bi_size;} bi_iter;};
struct throtl_service_queue {unsigned int nr_queued_bps[2],nr_queued_iops[2];};
"""+functions+b"""
void original(unsigned int iops,unsigned long elapsed,unsigned int op,unsigned int size,unsigned int bpsq,unsigned int iopsq,uint64_t *out) {
    struct bio bio={op,{size}};struct throtl_service_queue sq={{bpsq,0},{iopsq,0}};
    out[0]=calculate_io_allowed(iops,elapsed);
    out[1]=throtl_bio_data_size(&bio);
    out[2]=sq_queued(&sq,0);
}
"""
        src=build/(str(hz)+opt+'.c');src.write_bytes(code)
        so=build/(str(hz)+opt+'.so')
        run(['gcc','-Wall','-Wextra','-Werror','-DHZ='+str(hz),'-'+opt,'-fPIC','-shared',src,'-o',so])
        f=C.CDLL(str(so)).original
        f.argtypes=[C.c_uint32,C.c_uint64]+[C.c_uint32]*4+[C.POINTER(C.c_uint64)];f.restype=None
        result[hz]=f
    return result
def cref(f,row):
    iops,elapsed,hz,*rest=row;out=(C.c_uint64*3)();f[hz](iops,elapsed,*rest,out);return tuple(out)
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
    f=C.CDLL(str(so)).native_linux_blk_throttle_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(iops,elapsed,hz,op,size,bpsq,iopsq):
    return min(((iops*elapsed)&U64)//hz,U32),512 if op%256==3 else size,(bpsq+iopsq)&U32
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
    rows=[]
    for hz in HZ:
        for iops in (0,1,2,10,1000,U32-1,U32):
            for elapsed in (0,1,hz-1,hz,hz+1,U32,1<<32,U64-1,U64):
                for op in (0,1,3,0x80000003,9):
                    for size in (0,1,511,512,513,U32):
                        rows.append((iops,elapsed,hz,op,size,U32,size))
    rng=random.Random(0x7A07)
    for _ in range(12000):
        rows.append((rng.randrange(1<<32),rng.randrange(1<<64),rng.choice(HZ),*[rng.randrange(1<<32) for _ in range(4)]))
    d=H.sha256();saturated=0;product_wrap=0;queue_wrap=0;discard=0;config={hz:0 for hz in HZ}
    for k,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        for fn in (f,f2):assert call(fn,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<10Q',*row,*result))
        iops,elapsed,hz,opf,size,bpsq,iopsq=row
        saturated+=int(result[0]==U32);product_wrap+=int(iops*elapsed>U64)
        queue_wrap+=int(bpsq+iopsq>U32);discard+=int(opf%256==3);config[hz]+=1
    assert all(v>0 for v in (saturated,product_wrap,queue_wrap,discard))
    shapes=0
    base=(1,100,100,0,512,1,2)
    for row in (base,(U32,U64,1000,U32,U32,U32,U32)):
        for il in (0,1,55,56,57,72):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(56,24):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j,vals in ((0,(1<<32,U64)),(2,(0,1,99,101,256,999,U64)),(3,(1<<32,U64)),(4,(1<<32,U64)),(5,(1<<32,U64)),(6,(1<<32,U64))):
        for v in vals:
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'product':(b'product:u64 = int.mul.wrap(ei,ej)',b'product:u64 = int.add.wrap(ei,ej)',(2,100,100,0,512,1,2)),
        'saturation':(b'allowed:u64 = call(above,m32a,q)',b'allowed:u64 = call(above,q,m32a)',base),
        'discard_sector':(b'sector:u64 = const() {"value":512}',b'sector:u64 = const() {"value":1024}',(0,0,100,3,0,0,0)),
        'queue_wrap':(b'queued:u64 = bit.and(total,m32a)',b'queued:u64 = bit.or(total,m32a)',base),
        'hz_domain':(b'c0:bool = compare.eq(hz,h100)',b'c0:bool = compare.ne(hz,h100)',base)}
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
    assert call(wrong,(1,100,0,0,512,0,0))==(ERR,None)
    receipt={'status':'PASS','scope':'pure LP64 copied numeric throttle limits and sizes',
       'comparison_rows':len(rows),'u64_product_wrap_rows':product_wrap,'u32_sum_wrap_rows':queue_wrap,'saturated_rows':saturated,'discard_size_rows':discard,'hz_profile_rows':config,'direct_relocations':1,'missing_provider_link_refused':True,'wrong_provider_numeric_detected':True,'provider_source_sha256':PROV_SOURCE,'provider_object_sha256':PROV_OBJECT,'provider_repository_commit':'ef8a05240f1408792324d1036584e69fb1ed2fb1',
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
