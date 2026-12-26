#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure signed math64 multiply-shift: separate strict arithmetic from kernel wrap profile."""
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
from test_linux_wide_mul_shift_v1_native import source_c

ROOT=Path(__file__).resolve().parents[2]
OLD_PROVIDER=ROOT/'src/linux_signed_mul_shift_scalar_v1.hepta'
PROVIDER=Path(__file__).with_name('scalar.hepta')
OLD_ADAPTER=ROOT/'src/linux_signed_mul_shift_values_v1.hepta'
ADAPTER=Path(__file__).with_name('candidate.hepta')
LOCK=ROOT/'compatibility/native-linux-signed-mul-shift-v1-linux-source-lock.json'
P='native_linux_mul_s64_u64_shr_scalar_v1';D='native_linux_mul_u64_u64_shr_scalar_v1'
U32=(1<<32)-1;U64=(1<<64)-1;MIN=-(1<<63);MAX=(1<<63)-1

LOW='native_linux_wide_product_low_v1';HIGH='native_linux_wide_product_high_v1'

def lock_data():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']+lock['hia_dependencies']:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    return lock

def original_source():
    lock=lock_data()
    header=(ROOT/lock['files'][0]['path']).read_text()
    abs_header=(ROOT/lock['files'][1]['path']).read_text()
    abs_macros=abs_header[abs_header.index('#define abs(x)'):abs_header.index('/**\n * abs_diff')]
    signed=re.search(r'static inline u64 mul_s64_u64_shr\([^\n]*\)\n\{.*?\n\}',header,re.S).group(0)
    return source_c()+'\ntypedef int64_t s64;\n'+abs_macros+'\n'+signed+'\nu64 signed_ref(s64 a,u64 b,u32 shift){return mul_s64_u64_shr(a,b,shift);}\n'

def refs(td):
    source=td/'original.c';source.write_text(original_source())
    fs={}
    for mode in range(4):
        profiles=[]
        for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
            p=td/f'c{mode}_{name}.so'
            run(['gcc','-std=gnu11','-shared','-fPIC',*flags,*(['-DCONFIG_ARCH_SUPPORTS_INT128=1'] if mode%2==0 else []),*(['-fno-strict-overflow'] if mode>=2 else []),source,'-o',p])
            f=C.CDLL(str(p)).signed_ref;f.argtypes=[C.c_int64,C.c_uint64,C.c_uint32];f.restype=C.c_uint64
            profiles.append(f)
        fs[mode]=profiles
    bad=td/'bad.c'
    bad.write_text(original_source()+'''int main(int argc,char**argv){if(argc!=2)return 2;volatile s64 min=(-9223372036854775807L-1);volatile s64 n=-1;volatile u64 high=1ULL<<63;volatile u32 bad=128;volatile u64 x;switch(argv[1][0]){case '0':x=signed_ref(min,1,0);break;case '1':x=signed_ref(n,high,0);break;case '2':x=signed_ref(1,1,bad);break;default:return 3;}(void)x;return 0;}
''')
    # Before loading full kernel wrap corpus, verify UBSan accepts both explicit signed-wrap cases
    # under the actual GCC kernel flag. Strict controls are isolated subprocess failures.
    for native in (True,False):
        for wrap in (True,False):
            exe=td/f'ub_{native}_{wrap}'
            run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined',*(['-DCONFIG_ARCH_SUPPORTS_INT128=1'] if native else []),*(['-fno-strict-overflow'] if wrap else []),bad,'-o',exe])
            for i in (0,1):
                p=S.run([str(exe),str(i)],capture_output=True)
                if wrap:assert p.returncode==0,(native,i,p.stderr)
                else:assert p.returncode!=0 and b'runtime error' in p.stderr,(native,i,p.stderr)
            if native and not wrap:
                p=S.run([str(exe),'2'],capture_output=True)
                assert p.returncode!=0 and b'runtime error' in p.stderr
    return fs

def make_obj(compiler,src,obj):
    obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    l=C.CDLL(str(path));p=getattr(l,P);a=l.native_linux_signed_mul_shift_values_v1
    p.argtypes=[C.c_int64,C.c_uint64,C.c_uint32];p.restype=C.c_uint64
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return p,a

def mapped(mode,s):
    return 64+(s&63) if mode%2 and s>=64 else s

def model(mode,a,b,s):
    if mode>3 or s>U32 or (mode%2==0 and s>127):return ERR,None
    mag=((abs(a)*b)>>mapped(mode,s))&U64
    out=(-mag)&U64 if a<0 else mag
    if mode<2 and (a==MIN or (a<0 and mag==1<<63)):return ERR,None
    return 0,out

def checked(f,k,a,b,s,il=32,ol=8,skew=0):
    raw=b'\x67'*16+struct.pack('<4Q',k,a&U64,b,s)+b'\x92'*48
    i=C.create_string_buffer(raw);sent=b'\xc4'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+8:]==sent[pos+8:]+b'\0'
    return status,struct.unpack_from('<Q',o.raw,pos)[0]

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock=lock_data();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);pr=PROVIDER.read_bytes();ad=ADAPTER.read_bytes()
        deps=[(ROOT/i['path']).read_bytes() for i in lock['hia_dependencies']]
        d0,d1,p,x=[td/f'{v}.o' for v in ('product','shift','provider','adapter')]
        cold=[td/f'{v}_cold.o' for v in ('product','shift','provider','adapter')]
        for raw,obj,repeat in zip([*deps,pr,ad],[d0,d1,p,x],cold):
            make_obj(compiler,raw,obj);make_obj(compiler,raw,repeat);assert obj.read_bytes()==repeat.read_bytes()
        for obj,dep in zip([d0,d1],lock['hia_dependencies']):assert sha(obj.read_bytes())==dep['object_sha256']
        assert set(run(['nm','-u',p]).decode().split()[1::2])=={LOW,HIGH}
        assert run(['nm','-u',x]).decode().split()==['U',P]
        relp=run(['readelf','-Wr',p]).decode();rela=run(['readelf','-Wr',x]).decode()
        assert relp.count('R_X86_64_PLT32')==2 and relp.count(LOW)==1 and relp.count(HIGH)==1 and rela.count('R_X86_64_PLT32')==1
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(s,d0,d1,p,x),link(s2,*cold),link(s3,*reversed(cold))]
        assert s.read_bytes()==s2.read_bytes()
        oldp,olda=td/'oldp.o',td/'olda.o';make_obj(compiler,OLD_PROVIDER.read_bytes(),oldp);make_obj(compiler,OLD_ADAPTER.read_bytes(),olda);pairs.append(link(td/'old.so',d0,d1,oldp,olda))
        guard_rows=bytearray()
        def record(k,a,b,shift,il=32,ol=8):
            status,v=model(k,a,b,shift) if (il,ol)==(32,8) else (ERR,None)
            guard_rows.extend(struct.pack('<8Q',k,a&U64,b,shift,il,ol,status,v if v is not None else 0))

        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(p),str(x)],capture_output=True)
        assert missing.returncode!=0 and LOW.encode() in missing.stderr and HIGH.encode() in missing.stderr
        wrong=pr.replace(HIGH.encode()+b'(u64,u64,u64)',HIGH.encode()+b'(u64,u64,u32)')
        assert wrong!=pr and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        originals=refs(td)
        rng=random.Random(0x5645)
        aa=[MIN,MIN+1,-(1<<32),-(1<<31),-3,-2,-1,0,1,2,3,1<<31,1<<32,MAX-1,MAX]
        bb=[0,1,2,3,U32,U32+1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
        counts=[0]*4;strict_ub=[0,0]
        digest=hashlib.sha256()
        for variant in (0,1):
            shifts=list(range(128))+([128,129,191,192,255,U32] if variant else [])
            rows=list(itertools.product(aa,bb,shifts))
            rows.extend((rng.randrange(MIN,MAX+1),rng.getrandbits(64),rng.randrange(1<<32) if variant else rng.randrange(128)) for _ in range(15000))
            for j,(a,b,shift) in enumerate(rows):
                kernel=variant+2;expected=model(kernel,a,b,shift)
                assert expected[0]==0
                for f in originals[kernel]:assert f(a,b,shift)==expected[1]
                strict=model(variant,a,b,shift)
                if strict[0]==0:
                    for f in originals[variant]:assert f(a,b,shift)==strict[1]
                    counts[variant]+=1
                else:strict_ub[variant]+=1
                for pfun,adapter in pairs:
                    assert pfun(a,b,mapped(kernel,shift))==expected[1]
                    assert checked(adapter,kernel,a,b,shift,skew=j%8)==expected
                    assert checked(adapter,variant,a,b,shift,skew=j%8)==strict
                record(kernel,a,b,shift);record(variant,a,b,shift)
                counts[kernel]+=1
                digest.update(struct.pack('<QqQQQ',kernel,a,b,shift,expected[1]))
        # Explicit original kernel signed-wrap cases and fallback alias.
        assert model(0,MIN,1,0)==(ERR,None) and model(2,MIN,1,0)==(0,1<<63)
        assert model(0,-1,1<<63,0)==(ERR,None) and model(2,-1,1<<63,0)==(0,1<<63)
        assert model(3,-(1<<62),1<<63,128)==(0,(-(1<<61))&U64)
        refusal=0
        for _,f in pairs:
            for row in [(0,1,2,128),(2,1,2,128),(1,1,2,1<<32),(3,1,2,1<<32),(4,1,2,1)]:
                assert checked(f,*row)==(ERR,None);refusal+=1
                if f is pairs[0][1]:record(*row)
            for il in (0,1,8,24,31,32,33,40):
                for ol in (0,1,7,8,9,16,24,32):
                    if(il,ol)==(32,8):continue
                    assert checked(f,0,1,3,7,il,ol)==(ERR,None);refusal+=1
                    if f is pairs[0][1]:record(0,1,3,7,il,ol)
        mutations=[
            (pr,b'result:u64 = int.sub.wrap(outbits,mask)',b'result:u64 = int.add.wrap(outbits,mask)',0,(2,-3,7,1)),
            (pr,b'mag:u64 = int.sub.wrap(toggled,mask)',b'mag:u64 = int.add.wrap(toggled,mask)',0,(2,-3,7,1)),
            (ad,b'bad:bool = bool.and(strict,amin)',b'bad:bool = bool.or(strict,amin)',1,(0,1,1,0)),
            (ad,b'low:u64 = bit.and(fs,mask)',b'low:u64 = const() {"value":0}',1,(3,-(1<<62),1<<63,65)),
            (ad,b'allowed:bool = compare.le(ns,limit)',b'allowed:bool = compare.lt(ns,limit)',1,(2,1,1,127)),
        ]
        for j,(src,before,after,which,row) in enumerate(mutations):
            assert src.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,src.replace(before,after),m)
            objs=[d0,d1,p,x];objs[2+which]=m
            _,f=link(td/f'm{j}.so',*objs)
            assert checked(f,*row)!=model(*row)
        (args.build/'guard-rows.bin').write_bytes(guard_rows)
        rec={'guard_rows':len(guard_rows)//64,'guard_rows_sha256':sha(guard_rows),'old_provider_object_sha256':sha(oldp.read_bytes()),'old_adapter_object_sha256':sha(olda.read_bytes()),'status':'PASS','scope':'ordinary signed mul_s64_u64_shr original strict/GCC-wrap and native128/fallback profile separation',
           'provider_source_sha256':sha(pr),'adapter_source_sha256':sha(ad),'compiler_sha256':PIN,
           'product_object_sha256':sha(d0.read_bytes()),'unsigned_shift_object_sha256':sha(d1.read_bytes()),
           'provider_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(x.read_bytes()),
           'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
           'original_profiles':'native128/fallback x strict/kernel -fno-strict-overflow x GCC O0/O2/UBSan',
           'valid_rows_by_mode':counts,'total_valid_profile_rows':sum(counts),'strict_signed_undefined_rows_by_profile':strict_ub,
           'strict_signed_undefined_no_write_calls':sum(strict_ub)*3,'strict_original_ubsan_failure_processes':5,
           'kernel_wrap_original_ubsan_nonfailure_controls':4,'other_no_write_refusal_calls':refusal,
           'compiled_mutants_detected':len(mutations),'typed_external_relocations':{LOW:1,HIGH:1,P:1},'typed_mismatch_compile_refused':True,'missing_product_provider_link_refused':True,
           'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
