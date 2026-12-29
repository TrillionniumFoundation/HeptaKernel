#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied scalar arithmetic only; no live block devices or throttling."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-byte-allowance-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_byte_allowance_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
PROV='native_linux_mul_u64_u64_div_u64_scalar_v1'
PSHA='015486d425b656e2341d4b721d746796f57873050045c8915d842cd659e41602'
OSHA='1ca295cb850513e155e60f71b551dc48ca0a5193edf31f5812b8250b7c7006fc'
MAX=(1<<64)-1
ERR=(1<<64)-22
HZ=(100,250,300,1000)
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text())
    assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    f=lock['fixture'];data=(ROOT/f['path']).read_bytes()
    assert ident(data)=={k:v for k,v in f.items() if k!='path'}
    items={}
    for name,want in lock['upstream'].items():
        raw=(original/lock['source_basenames'].get(name,Path(name).name)).read_bytes()
        assert ident(raw)==want
        items[name]=raw
    extracts=[]
    for name,start,end,include in lock['extraction_rules']:
        b=items[name];i=b.index(start.encode());j=b.index(end.encode(),i)
        extracts.append(b[i:j+len(end.encode()) if include else j])
    assert b'\n\n'.join(extracts)+b'\n'==data
    return data
def oracle(build,functions,flags,label):
    results={}
    for hz in HZ:
        code=b"""
#include <stdint.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define U64_MAX UINT64_MAX
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define statically_true(x) (__builtin_constant_p(x) && (x))
static inline int fls(u32 n) {return n ? 32-__builtin_clz(n):0;}
static inline int fls64(u64 n) {return n ? 64-__builtin_clzll(n):0;}
"""+functions+b"""
u64 original(u64 bps,unsigned long elapsed) {return calculate_bytes_allowed(bps,elapsed);}
"""
        src=build/(str(hz)+label+'.c');src.write_bytes(code)
        so=src.with_suffix('.so')
        run(['gcc','-Wall','-Wextra','-Werror','-DHZ='+str(hz),*flags,'-fPIC','-shared',src,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint64,C.c_uint64];f.restype=C.c_uint64
        results[hz]=f
    return results
def native(build,compiler,source,label,provider,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',PROV]
    relocation=run(['readelf','-Wr',obj]).decode()
    assert relocation.count('R_X86_64_PLT32')==1 and relocation.count(PROV)==1
    so=obj.with_suffix('.so')
    pair=[obj,provider]
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(pair[::-1] if reverse else pair)])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_byte_allowance_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=24,ol=8,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<3Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+8:]==oo[off+8:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<Q',now[off:off+8])[0]
def model(b,e,h):
    gap=b.bit_length()+e.bit_length()-h.bit_length()-1
    if gap>62:return MAX
    q=b*e//h
    assert q<=MAX
    return q
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original','provider'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();provider=a.provider.read_bytes();assert sha(provider)==PSHA
    po=build/'provider.o';po2=build/'provider2.o'
    for o in (po,po2):o.write_bytes(run([comp],input=provider,env={'PATH':''}))
    assert po.read_bytes()==po2.read_bytes() and sha(po.read_bytes())==OSHA
    f,obj=native(build,comp,source,'cold-a',po)
    g,obj2=native(build,comp,source,'cold-b',po2,True)
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    edges=sorted({1,2,3,MAX,*[v for i in range(64) for v in ((1<<i)-1,1<<i,min(MAX,(1<<i)+1)) if v>0]})
    rows=[(b,e,h) for h in HZ for b in edges for e in edges]
    rng=random.Random(0xB17E)
    for _ in range(12000):
        h=rng.choice(HZ);rows.append((rng.randrange(1,1<<rng.randrange(1,65)),rng.randrange(1,1<<rng.randrange(1,65)),h))
    digest=H.sha256();stats={'guard_saturated':0,'guard_exact_boundary_62':0,'guard_exact_boundary_63':0,'wide_product_fit':0,'quotient_zero':0,'conservative_saturation':0}
    for idx,row in enumerate(rows):
        b,e,h=row;expected=model(*row);gap=b.bit_length()+e.bit_length()-h.bit_length()-1
        assert all(c[h](b,e)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,expected),row
        digest.update(struct.pack('<4Q',*row,expected))
        stats['guard_saturated']+=gap>62;stats['guard_exact_boundary_62']+=gap==62;stats['guard_exact_boundary_63']+=gap==63
        stats['wide_product_fit']+=gap<=62 and b*e>MAX;stats['quotient_zero']+=expected==0
        stats['conservative_saturation']+=gap>62 and b*e//h<=MAX
    assert all(stats.values()),stats
    shapes=0
    for row in ((1,100,100),(MAX,MAX,1000)):
        for il in (0,1,23,24,25,64):
            for ol in (0,1,7,8,9,32):
                if (il,ol)!=(24,8):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[(0,1,100),(1,0,100),(0,0,250)]+[(1,1,h) for h in (0,1,99,101,256,299,301,999,1001,MAX)]
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    base=(2,200,100);sent=(MAX,MAX,100)
    mutations={
      'guard_off_by_one':(b'compare.lt(bound,sum)',b'compare.le(bound,sum)',(1<<62,64,100)),
      'wrong_sentinel':(b'const() {"value":18446744073709551615}',b'const() {"value":18446744073709551614}',sent),
      'wrong_wide_argument':(b'call(qb,qe,qh)',b'call(qb,qb,qh)',base),
      'wrong_log_count':(b'int.add.wrap(sc,o)',b'int.add.wrap(sc,sc)',(1<<63,64,100))}
    detected=[]
    # The wrong-log mutant may pass an out-of-range pair to the generic
    # provider, which defines saturation. Do not call undefined original C.
    for name,(old,new,row) in mutations.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name,po)
        assert call(mut,row)!=(0,model(*row)),name
        detected.append(name)
    cmd=['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/'missing.so',obj]
    miss=S.run(cmd,capture_output=True);assert miss.returncode!=0 and PROV.encode() in miss.stderr
    old=b'q:u64 = call(a,b,zero,d) {"function":"native_linux_mul_u64_add_u64_div_u64_generic_scalar_v1"}'
    assert provider.count(old)==1
    bad=build/'bad-provider.o';bad.write_bytes(run([comp],input=provider.replace(old,old.replace(b'(a,b,zero,d)',b'(a,a,zero,d)')),env={'PATH':''}))
    wrong,_=native(build,comp,source,'wrong-provider',bad)
    assert call(wrong,base)!=(0,model(*base));assert call(wrong,sent)==(0,MAX)
    assert call(wrong,(0,1,100))==(ERR,None)
    type_bad=source.replace(b'(u64,u64,u64) -> (u64)',b'(u64,u32,u64) -> (u64)')
    refusal=S.run([comp],input=type_bad,env={'PATH':''},capture_output=True)
    assert refusal.returncode!=0 and not refusal.stdout
    receipt={'status':'PASS','scope':'copied positive LP64 bytes allowance scalar only','comparison_rows':len(rows),**stats,
     'hz_profiles':list(HZ),'original_profiles':['O0','O2','O2-UBSan'],'shape_refusals':shapes,'domain_refusals':len(invalid),
     'compiled_semantic_mutants_detected':detected,'provider_source_sha256':PSHA,'provider_object_sha256':OSHA,
     'provider_repository_commit':'87640520ff92fc8827a828fca032a6a9b5aaa3cd','provider_git_blob':'581035503b3454b8cbb5fce7a286adecbe9e0261',
     'direct_relocations':1,'typed_mismatch_refused':True,'missing_provider_link_refused':True,'wrong_provider_numeric_detected':True,
     'wrong_provider_guard_bypass_verified':True,'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
     'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':digest.hexdigest(),
     'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
