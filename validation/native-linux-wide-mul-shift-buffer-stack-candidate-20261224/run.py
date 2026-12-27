#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure wide multiply/shift exact unsigned math64 native128 and fallback values."""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import random
import re
import struct
import subprocess as S
import tempfile
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tests"))
from test_linux_int_pow_v1_native import sha,run,PIN,ERR

ROOT=Path(__file__).resolve().parents[2]
PRODUCT=ROOT/'src/linux_wide_product_scalar_v1.hepta'
OLD_SHIFT=ROOT/'src/linux_wide_mul_shift_scalar_v1.hepta'
SHIFT=Path(__file__).with_name('scalar.hepta')
OLD_ADAPTER=ROOT/'src/linux_wide_mul_shift_values_v1.hepta'
ADAPTER=Path(__file__).with_name('candidate.hepta')
LOCK=ROOT/'compatibility/native-linux-wide-mul-shift-v1-linux-source-lock.json'
LOW='native_linux_wide_product_low_v1';HIGH='native_linux_wide_product_high_v1'
SHIFT_NAMES=['native_linux_mul_u64_u64_shr_scalar_v1','native_linux_mul_u64_u32_shr_scalar_v1','native_linux_mul_u64_u32_add_u64_shr_scalar_v1']
U32=(1<<32)-1;U64=(1<<64)-1

def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    raw={}
    for item in lock['files']+[lock['prior_wide_arithmetic']]:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
        raw[item.get('upstream_path','prior')]=b.decode()
    old='fn wide_high('+raw['prior'].split('\nfn wide_high(',1)[1]
    new=PRODUCT.read_text().split('\nfn native_linux_wide_product_high_v1(',1)[1]
    assert old=='fn wide_high('+new
    return raw

def source_c():
    raw=verify_lock()
    h=raw['include/linux/math64.h'];v=raw['include/vdso/math64.h']
    corner='#if defined(CONFIG_ARCH_SUPPORTS_INT128) && defined(__SIZEOF_INT128__)'
    vd=v[v.index(corner):v.rfind('#endif /* __VDSO_MATH64_H */')]
    math=h[h.index(corner):h.index('#ifndef mul_s64_u64_shr')]
    helper=re.search(r'static inline u64 mul_u32_u32\([^\n]*\)\n\{.*?\n\}',h,re.S).group(0)
    base='''#include <stdint.h>
#include <stdbool.h>
typedef uint32_t u32;typedef uint64_t u64;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
'''
    wrap='''u64 wide_ref(u64 a,u64 b,u32 s){return mul_u64_u64_shr(a,b,s);}
u64 narrow_ref(u64 a,u32 b,u32 s){return mul_u64_u32_shr(a,b,s);}
u64 add_ref(u64 a,u32 b,u64 c,u32 s){return mul_u64_u32_add_u64_shr(a,b,c,s);}
'''
    return base+vd+'\n#ifndef mul_u32_u32\n'+helper+'\n#endif\n'+math+'\n'+wrap

def refs(td):
    source=td/'source.c';source.write_text(source_c())
    fs=[]
    for native in (True,False):
        profile=[]
        for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
            so=td/(('native' if native else 'fallback')+'_'+name+'.so')
            run(['gcc','-shared','-fPIC','-std=gnu11',*flags,*(['-DCONFIG_ARCH_SUPPORTS_INT128=1'] if native else []),source,'-o',so])
            l=C.CDLL(str(so))
            a,b,c=l.wide_ref,l.narrow_ref,l.add_ref
            a.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32];a.restype=C.c_uint64
            b.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];b.restype=C.c_uint64
            c.argtypes=[C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint32];c.restype=C.c_uint64
            profile.append((a,b,c))
        fs.append(profile)
    bad=td/'bad.c';bad.write_text(source_c()+'''#include <stdlib.h>
int main(int argc,char**argv){if(argc!=2)return 2;volatile u64 a=1ULL<<32;volatile u32 b=7;volatile u64 c=3;volatile u32 s128=128,s33=33,s64=64;volatile u64 r=0;switch(atoi(argv[1])){case 0:r=wide_ref(a,b,s128);break;case 1:r=narrow_ref(a,b,s128);break;case 2:r=add_ref(a,b,c,s128);break;case 3:r=narrow_ref(a,b,s33);break;case 4:r=narrow_ref(a,b,s64);break;case 5:r=add_ref(a,b,c,s33);break;case 6:r=add_ref(a,b,c,s64);break;default:return 3;}(void)r;return 0;}
''')
    for native,items in [(True,range(3)),(False,range(3,7))]:
        exe=td/('ub_native' if native else 'ub_fallback')
        run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined',*(['-DCONFIG_ARCH_SUPPORTS_INT128=1'] if native else []),bad,'-o',exe])
        for i in items:
            r=S.run([str(exe),str(i)],capture_output=True)
            assert r.returncode!=0 and b'runtime error' in r.stderr,(i,r.stderr)
    return fs

def make_obj(compiler,src,out):
    out.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',out]).decode()

def link(path,*objects):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objects])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    l=C.CDLL(str(path));p0=getattr(l,LOW);p1=getattr(l,HIGH)
    for f in (p0,p1):f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64
    fs=[getattr(l,n) for n in SHIFT_NAMES]
    fs[0].argtypes=[C.c_uint64,C.c_uint64,C.c_uint32]
    fs[1].argtypes=[C.c_uint64,C.c_uint32,C.c_uint32]
    fs[2].argtypes=[C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint32]
    for f in fs:f.restype=C.c_uint64
    a=l.native_linux_wide_mul_shift_values_v1
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return p0,p1,fs,a

def checked(f,k,a,b,c,s,il=40,ol=8,skew=0):
    raw=b'\x36'*16+struct.pack('<5Q',k,a,b,c,s)+b'\x19'*48
    i=C.create_string_buffer(raw);sent=b'\xe3'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+8:]==sent[pos+8:]+b'\0'
    return status,struct.unpack_from('<Q',o.raw,pos)[0]

def model(k,a,b,c,s):
    if k>5 or s>U32 or (k<4 and c) or (k>=2 and b>U32):return ERR,None
    if k%2==0:
        if s>127:return ERR,None
    elif k==1:
        if s>=64:s=64+(s&63)
    elif s>63 or (a>>32 and s>32):return ERR,None
    return 0,((a*b+c)>>s)&U64

def effective(k,s):return 64+(s&63) if k==1 and s>=64 else s

def callop(f,k,a,b,c,s):
    if k<4:return f(a,b,s)
    return f(a,b,c,s)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);ps=PRODUCT.read_bytes();ss=SHIFT.read_bytes();ad=ADAPTER.read_bytes()
        p,p2,s,s2,x,x2=[td/f'{n}.o' for n in ('product','product_cold','shift','shift_cold','adapter','adapter_cold')]
        for raw,obj in [(ps,p),(ps,p2),(ss,s),(ss,s2),(ad,x),(ad,x2)]:make_obj(compiler,raw,obj)
        assert p.read_bytes()==p2.read_bytes() and s.read_bytes()==s2.read_bytes() and x.read_bytes()==x2.read_bytes()
        assert not run(['nm','-u',p]).strip()
        assert set(run(['nm','-u',s]).decode().split()[1::2])=={LOW,HIGH}
        assert set(run(['nm','-u',x]).decode().split()[1::2])==set(SHIFT_NAMES)
        rel1=run(['readelf','-Wr',s]).decode();rel2=run(['readelf','-Wr',x]).decode()
        assert rel1.count('R_X86_64_PLT32')==6 and rel2.count('R_X86_64_PLT32')==3
        for key in (LOW,HIGH):assert rel1.count(key)==3
        for key in SHIFT_NAMES:assert rel2.count(key)==1
        f0,f1,f2=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(f0,p,s,x),link(f1,p2,s2,x2),link(f2,x2,s2,p2)]
        assert f0.read_bytes()==f1.read_bytes()
        oldp,olda=td/'oldp.o',td/'olda.o';make_obj(compiler,OLD_SHIFT.read_bytes(),oldp);make_obj(compiler,OLD_ADAPTER.read_bytes(),olda);pairs.append(link(td/'old.so',p,oldp,olda))
        guard_rows=bytearray()
        def record(k,a,b,c,shift,il=40,ol=8):
            status,v=model(k,a,b,c,shift) if (il,ol)==(40,8) else (ERR,None)
            guard_rows.extend(struct.pack('<9Q',k,a,b,c,shift,il,ol,status,v if v is not None else 0))

        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(s),str(x)],capture_output=True)
        assert miss.returncode!=0 and LOW.encode() in miss.stderr and HIGH.encode() in miss.stderr
        wrong=ss.replace(HIGH.encode()+b'(u64,u64,u64)',HIGH.encode()+b'(u64,u64,u32)')
        assert wrong!=ss and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        original=refs(td);rng=random.Random(0x64C0)
        full=[0,1,2,3,U32-1,U32,U32+1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
        short=[0,1,2,3,(1<<31)-1,1<<31,(1<<31)+1,U32-1,U32]
        rows=[]
        for k in range(6):
            bs=full if k<2 else short
            shifts=list(range(128))+([128,129,191,192,255,U32] if k==1 else [])
            for a,b,t in itertools.product(full,bs,shifts):
                c=0 if k<4 else (U64 if (a+b+t)%2 else U32+1)
                if model(k,a,b,c,t)[0]==0:rows.append((k,a,b,c,t))
            for _ in range(5000):
                a=rng.getrandbits(64);b=rng.getrandbits(64 if k<2 else 32);c=rng.getrandbits(64) if k>=4 else 0
                if k in (3,5):
                    if rng.randrange(2):a=rng.getrandbits(32)
                    shift=rng.randrange(64 if a>>32==0 else 33)
                elif k==1:shift=rng.getrandbits(32)
                else:shift=rng.randrange(128)
                rows.append((k,a,b,c,shift))
        digest=hashlib.sha256();counts=[0]*6
        for j,row in enumerate(rows):
            k,a,b,c,sft=row
            _,want=model(*row);assert want is not None
            product=a*b+c
            for profile in original[k%2]:assert callop(profile[k//2],*row)==want,row
            for pl,ph,fs,adapter in pairs:
                assert pl(a,b,c)==product&U64 and ph(a,b,c)==product>>64
                shift=effective(k,sft)
                assert callop(fs[k//2],k,a,b,c,shift)==want
                assert checked(adapter,*row,skew=j%8)==(0,want)
            record(*row)
            counts[k]+=1;digest.update(struct.pack('<6Q',*row,want))
        # Original full fallback shift 128 is defined and does not mean a 128-bit shift.
        witness=(1,1<<63,1<<63,0,128)
        assert model(*witness)==(0,1<<62) and ((1<<63)*(1<<63)>>128)==0
        for profile in original[1]:assert callop(profile[0],*witness)==1<<62
        refusals=0
        invalid=[(0,1,2,0,128),(2,1,2,0,128),(4,1,2,3,128),
                 (3,1<<32,3,0,33),(3,1,3,0,64),(5,1<<32,3,0,33),(5,1,3,0,64),
                 (2,1,1<<32,0,1),(0,1,2,1,1),(6,1,2,0,1),(1,1,2,0,1<<32)]
        for _,_,_,f in pairs:
            for row in invalid:
                assert checked(f,*row)==(ERR,None);refusals+=1
                if f is pairs[0][3]:record(*row)
            for il in (0,1,8,24,39,40,41,48):
                for ol in (0,1,7,8,9,16,24,32):
                    if(il,ol)==(40,8):continue
                    assert checked(f,0,1,3,0,1,il,ol)==(ERR,None);refusals+=1
                    if f is pairs[0][3]:record(0,1,3,0,1,il,ol)
        mutations=[
            (ps,b'carry:bool = compare.lt(added,low)',b'carry:bool = compare.lt(low,added)',0,(4,U64,1,1,64)),
            (ss,b'combined:u64 = bit.or(from_low,from_hi)',b'combined:u64 = bit.and(from_low,from_hi)',1,(0,U64,U64,0,31)),
            (ad,b'masked:u64 = bit.and(fs,mask63)',b'masked:u64 = const() {"value":0}',2,(1,U64,U64,0,65)),
            (ad,b'high_shift:bool = compare.le(es,bit32)',b'high_shift:bool = compare.le(bit32,es)',2,(3,1<<32,3,0,33)),
            (ad,b'valid_native:bool = compare.le(ns,maxshift)',b'valid_native:bool = compare.lt(ns,maxshift)',2,(0,U64,U64,0,127)),
        ]
        for j,(src,before,after,which,row) in enumerate(mutations):
            assert src.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,src.replace(before,after),m)
            objs=[p,s,x];objs[which]=m
            _,_,_,f=link(td/f'm{j}.so',*objs)
            assert checked(f,*row)!=model(*row)
        (args.build/'guard-rows.bin').write_bytes(guard_rows)
        rec={'guard_rows':len(guard_rows)//72,'guard_rows_sha256':sha(guard_rows),'old_shift_object_sha256':sha(oldp.read_bytes()),'old_adapter_object_sha256':sha(olda.read_bytes()),'status':'PASS','scope':'ordinary unsigned wide product and mul shift original native128/fallback numerical profiles',
           'product_source_sha256':sha(ps),'shift_source_sha256':sha(ss),'adapter_source_sha256':sha(ad),'compiler_sha256':PIN,
           'product_object_sha256':sha(p.read_bytes()),'shift_object_sha256':sha(s.read_bytes()),'adapter_object_sha256':sha(x.read_bytes()),
           'linked_sha256':sha(f0.read_bytes()),'reverse_link_sha256':sha(f2.read_bytes()),'cold_objects_identical':True,
           'original_profiles':['native128 GCC O0/O2/UBSan','fallback GCC O0/O2/UBSan'],
           'valid_rows_by_mode':counts,'valid_rows':sum(counts),'original_undefined_ubsan_process_controls':7,
           'wide_fallback_shift128_witness':{'input':list(witness),'original':1<<62,'mathematical_wide_shift':0},
           'typed_external_relocations':{LOW:3,HIGH:3,**dict.fromkeys(SHIFT_NAMES,1)},
           'typed_mismatch_compile_refused':True,'missing_product_link_refused':True,
           'no_write_refusal_calls':refusals,'compiled_mutants_detected':len(mutations),
           'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
