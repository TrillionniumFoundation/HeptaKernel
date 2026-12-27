#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary basic reciprocal numerical algorithm; exact original C and quotient identity."""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct
import subprocess as S
import tempfile
from test_linux_int_pow_v1_native import sha,run,PIN,ERR

ROOT=Path(__file__).resolve().parents[1]
PROVIDER=ROOT/'src/linux_reciprocal_div_scalar_v1.hepta'
ADAPTER=ROOT/'src/linux_reciprocal_div_values_v1.hepta'
REF=ROOT/'tests/linux_reference/reciprocal_div_locked'
LOCK=ROOT/'compatibility/native-linux-reciprocal-div-v1-linux-source-lock.json'
P='native_linux_reciprocal_value_packed_v1';Q='native_linux_reciprocal_divide_scalar_v1'
U32=(1<<32)-1;U64=(1<<64)-1

def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']:
        b=(REF/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']

def recip(d):
    l=(d-1).bit_length()
    m=((1<<32)*((1<<l)-d)//d+1)&U32
    return m,min(l,1),max(l-1,0)

def apply(a,m,sh1,sh2):
    t=a*m//(1<<32)
    return (t+(a-t)//(1<<sh1))//(1<<sh2)

def packed(m,s1,s2):return m|(s1<<32)|(s2<<40)

def refs(td):
    linux=td/'linux';asm=td/'asm';generic=td/'asm-generic'
    linux.mkdir();asm.mkdir();generic.mkdir()
    (linux/'types.h').write_text('#include <stdint.h>\n#include <stdbool.h>\ntypedef uint64_t u64; typedef uint32_t u32; typedef uint8_t u8;\n#define BITS_PER_LONG 64\n')
    (linux/'compiler.h').write_text('#define statically_true(x) (__builtin_constant_p(x) && (x))\n')
    (linux/'bitops.h').write_text('#include <stdint.h>\nstatic inline int fls(uint32_t x){return x?32-__builtin_clz(x):0;}\n')
    (linux/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    (linux/'bug.h').write_text('#define WARN(c,...) ((void)(c))\n') # advanced function not called
    (linux/'limits.h').write_text('#include <stdint.h>\n#define U32_MAX UINT32_MAX\n')
    (linux/'math.h').write_text('#include <asm/div64.h>\n')
    (linux/'minmax.h').write_text('#define min(a,b) ((a)<(b)?(a):(b))\n#define max(a,b) ((a)>(b)?(a):(b))\n')
    (linux/'reciprocal_div.h').write_bytes((REF/'include/linux/reciprocal_div.h').read_bytes())
    (asm/'div64.h').write_bytes((REF/'arch/x86/include/asm/div64.h').read_bytes())
    (generic/'div64.h').write_bytes((REF/'include/asm-generic/div64.h').read_bytes())
    wrap=td/'wrap.c'
    wrap.write_text('''#include <linux/reciprocal_div.h>
u64 generated(u32 d){struct reciprocal_value r=reciprocal_value(d);return (u64)r.m|((u64)r.sh1<<32)|((u64)r.sh2<<40);}
u32 quotient(u32 a,u32 m,u8 x,u8 y){struct reciprocal_value r={m,x,y};return reciprocal_divide(a,r);}
''')
    profiles=[]
    original=REF/'lib/math/reciprocal_div.c'
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(name+'.so');run(['gcc','-std=gnu11','-fPIC','-shared',*flags,'-I',td,original,wrap,'-o',p])
        l=C.CDLL(str(p));g=l.generated;q=l.quotient
        g.argtypes=[C.c_uint32];g.restype=C.c_uint64
        q.argtypes=[C.c_uint32,C.c_uint32,C.c_uint8,C.c_uint8];q.restype=C.c_uint32
        profiles.append((g,q))
    ub=td/'ub.c';ub.write_text('''#include <linux/reciprocal_div.h>
#include <stdlib.h>
extern u64 generated(u32);
extern u32 quotient(u32,u32,u8,u8);
int main(int argc,char**argv){if(argc!=2)return 2;volatile u32 z=0;volatile u8 s=32;volatile u64 v=0;switch(atoi(argv[1])){case 0:v=generated(z);break;case 1:v=quotient(17,13,s,0);break;case 2:v=quotient(17,13,0,s);break;default:return 3;}(void)v;return 0;}
''')
    exe=td/'ub';run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined','-I',td,original,wrap,ub,'-o',exe])
    for i in range(3):
        r=S.run([str(exe),str(i)],capture_output=True);assert r.returncode!=0 and b'runtime error' in r.stderr,(i,r.stderr)
    return profiles

def make_obj(compiler,src,obj):
    obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objects):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objects])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    l=C.CDLL(str(path));p=getattr(l,P);q=getattr(l,Q);f=l.native_linux_reciprocal_div_values_v1
    p.argtypes=[C.c_uint32];p.restype=C.c_uint64
    q.argtypes=[C.c_uint32,C.c_uint32,C.c_uint8,C.c_uint8];q.restype=C.c_uint32
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return p,q,f

def checked(f,k,n,m,s1,s2,il=40,ol=32,skew=0):
    raw=b'\x39'*16+struct.pack('<5Q',k,n,m,s1,s2)+b'\xb9'*48
    i=C.create_string_buffer(raw);sent=b'\x83'*80;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+32:]==sent[pos+32:]+b'\0'
    return status,struct.unpack_from('<4Q',o.raw,pos)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    verify_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);ps=PROVIDER.read_bytes();asrc=ADAPTER.read_bytes()
        p,p2,x,x2=[td/f'{n}.o' for n in ('provider','provider_cold','adapter','adapter_cold')]
        for raw,o in [(ps,p),(ps,p2),(asrc,x),(asrc,x2)]:make_obj(compiler,raw,o)
        assert p.read_bytes()==p2.read_bytes() and x.read_bytes()==x2.read_bytes()
        assert not run(['nm','-u',p]).strip()
        assert set(run(['nm','-u',x]).decode().split()[1::2])=={P,Q}
        rel=run(['readelf','-Wr',x]).decode()
        assert rel.count('R_X86_64_PLT32')==2 and rel.count(P)==rel.count(Q)==1
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(s,p,x),link(s2,p2,x2),link(s3,x2,p2)]
        assert s.read_bytes()==s2.read_bytes()
        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(x)],capture_output=True)
        assert missing.returncode!=0 and P.encode() in missing.stderr and Q.encode() in missing.stderr
        wrong=asrc.replace(P.encode()+b'(u32)',P.encode()+b'(u64)')
        assert wrong!=asrc and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        originals=refs(td)
        rng=random.Random(0xC1D3)
        edged={0,1,2,3,U32,U32-1}
        for i in range(32):edged.update(x for x in ((1<<i)-1,1<<i,(1<<i)+1) if 0<=x<=U32)
        rows=[]
        for d in range(1,65537):
            rows.extend((a,d) for a in (0,d-1,d,U32,rng.getrandbits(32)))
        rows.extend((a,d) for a,d in itertools.product(sorted(edged),sorted(edged-{0})))
        for _ in range(40000):
            d=rng.randrange(1,U32+1)
            rows.append((rng.getrandbits(32),d))
            base=d*rng.randrange(U32//d+1)
            rows.extend((v,d) for v in (base-1,base,base+1) if 0<=v<=U32)
        digest=hashlib.sha256()
        for j,(a,d) in enumerate(rows):
            m,t1,t2=recip(d);pval=packed(m,t1,t2);want=a//d
            assert apply(a,m,t1,t2)==want
            for gr,cr in originals:assert gr(d)==pval and cr(a,m,t1,t2)==want
            for gp,gq,fn in pairs:
                assert gp(d)==pval and gq(a,m,t1,t2)==want
                assert checked(fn,0,a,d,0,0,skew=j%8)==(0,(m,t1,t2,want))
            digest.update(struct.pack('<6I',a,d,m,t1,t2,want))
        arb=[]
        small=[0,1,2,3,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
        arb.extend(itertools.product(small,small,range(32),range(32)))
        arb.extend((rng.getrandbits(32),rng.getrandbits(32),rng.randrange(32),rng.randrange(32)) for _ in range(30000))
        for j,(a,m,t1,t2) in enumerate(arb):
            want=apply(a,m,t1,t2)
            for _,cr in originals:assert cr(a,m,t1,t2)==want
            for _,gq,fn in pairs:
                assert gq(a,m,t1,t2)==want
                assert checked(fn,1,a,m,t1,t2,skew=j%8)==(0,(m,t1,t2,want))
            digest.update(struct.pack('<5I',a,m,t1,t2,want))
        refusals=0
        bad=[(0,17,0,0,0),(0,17,7,1,0),(0,17,7,0,1),(0,1<<32,7,0,0),(0,17,1<<32,0,0),(1,17,7,32,0),(1,17,7,0,32),(1,17,7,U64,0),(1,17,1<<32,0,0),(2,17,7,0,0)]
        for _,_,fn in pairs:
            for row in bad:
                assert checked(fn,*row)==(ERR,None);refusals+=1
            for il in (0,1,8,24,39,40,41,48):
                for ol in (0,1,8,16,31,32,33,64):
                    if(il,ol)==(40,32):continue
                    assert checked(fn,0,17,7,0,0,il,ol)==(ERR,None);refusals+=1
        def exp(row):
            k,n,m,s1,s2=row
            if k==0:m,s1,s2=recip(m)
            return 0,(m,s1,s2,apply(n,m,s1,s2))
        mutations=[
            (b'm_raw:u64 = int.add.wrap(q,onem)',b'm_raw:u64 = int.sub.wrap(q,onem)',(0,17,7,0,0),(1,17,7,0,0)),
            (b'bits32:u64 = const() {"value":32}',b'bits32:u64 = const() {"value":31}',(1,U32,U32,1,0),(1,0,7,1,0)),
            (b'jump packed(sm,ones,sh2)',b'jump packed(sm,sh2,ones)',(0,17,2,0,0),(0,17,3,0,0)),
        ]
        for j,(before,after,badrow,goodrow) in enumerate(mutations):
            assert ps.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,ps.replace(before,after),m)
            _,_,f=link(td/f'm{j}.so',m,x)
            assert checked(f,*badrow)!=exp(badrow)
            assert checked(f,*goodrow)==exp(goodrow)
        rec={'status':'PASS','scope':'ordinary basic reciprocal_value/reciprocal_divide exact unsigned values with typed provider',
         'provider_source_sha256':sha(ps),'adapter_source_sha256':sha(asrc),'compiler_sha256':PIN,
         'provider_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(x.read_bytes()),'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),
         'cold_objects_identical':True,'typed_external_relocations':{P:'R_X86_64_PLT32',Q:'R_X86_64_PLT32'},'typed_mismatch_compile_refused':True,'missing_provider_link_refused':True,
         'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'original_ub_control_processes':3,
         'generated_reciprocal_division_rows':len(rows),'arbitrary_struct_valid_shift_rows':len(arb),
         'no_write_refusal_calls':refusals,'compiled_mutants_detected':len(mutations),
         'transcript_sha256':digest.hexdigest(),'advanced_or_jit_qualified':False,'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
