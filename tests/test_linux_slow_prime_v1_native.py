#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Only original slow numeric prime helpers with canonical ordinary sqrt dependency."""
import argparse
import ctypes as C
import hashlib
import math
import json
from pathlib import Path
import random
import re
import struct
import subprocess as S
import tempfile
from test_linux_int_pow_v1_native import sha,run,PIN,ERR

ROOT=Path(__file__).resolve().parents[1]
PROVIDER=ROOT/'src/linux_slow_prime_scalar_v1.hepta'
ADAPTER=ROOT/'src/linux_slow_prime_values_v1.hepta'
SQRT=ROOT/'src/linux_int_sqrt_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-slow-prime-v1-linux-source-lock.json'
I='native_linux_slow_is_prime_number_v1';N='native_linux_slow_next_prime_number_v1';D='native_linux_int_sqrt64_v1'
U64=(1<<64)-1

def verify_sources():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']+[lock['hia_dependency']]:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    return lock

def refs(td):
    lock=verify_sources()
    raw=(ROOT/lock['files'][0]['path']).read_text()
    slow=re.search(r'bool slow_is_prime_number\([^\n]*\)\n\{.*?\n\}',raw,re.S).group(0)
    nxt=re.search(r'static unsigned long slow_next_prime_number\([^\n]*\)\n\{.*?\n\}',raw,re.S).group(0)
    helper=td/'helper.c'
    helper.write_text('#include <stdbool.h>\n#include <limits.h>\nunsigned long int_sqrt(unsigned long);\n_Static_assert(sizeof(unsigned long)==8,"LP64");\n'+slow+'\n'+nxt+'\nunsigned long next_ref(unsigned long x){return slow_next_prime_number(x);}\n')
    inc=td/'linux';inc.mkdir()
    (inc/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    (inc/'bitops.h').write_text('static inline unsigned long __fls(unsigned long x){return 63-__builtin_clzl(x);}\n')
    (inc/'limits.h').write_text('#include <limits.h>\n')
    (inc/'math.h').write_text('#define BITS_PER_LONG 64\n')
    sqrt=ROOT/lock['files'][1]['path']
    fs=[]
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(name+'.so');run(['gcc','-shared','-fPIC','-std=gnu11',*flags,'-I',td,helper,sqrt,'-o',p])
        l=C.CDLL(str(p));i=l.slow_is_prime_number;n=l.next_ref
        i.argtypes=[C.c_ulong];i.restype=C.c_bool;n.argtypes=[C.c_ulong];n.restype=C.c_ulong
        fs.append((i,n))
    return fs

def is_mathematical_prime(x):
    if x<2:return False
    if x%2==0:return x==2
    # Independent ascending odd trial divisors, not the original descending loop.
    y=3
    while y*y<=x:
        if x%y==0:return False
        y+=2
    return True

def is_slow(x):return x==1 or is_mathematical_prime(x)

def next_slow(x):
    while x<U64:
        x+=1
        if is_slow(x):break
    return x

def make_obj(compiler,src,obj):
    obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    l=C.CDLL(str(path));i=getattr(l,I);n=getattr(l,N);d=getattr(l,D);a=l.native_linux_slow_prime_values_v1
    i.argtypes=[C.c_uint64];i.restype=C.c_bool
    n.argtypes=[C.c_uint64];n.restype=C.c_uint64
    d.argtypes=[C.c_uint64];d.restype=C.c_uint64
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return i,n,d,a

def checked(a,k,x,il=16,ol=8,skew=0):
    raw=b'\x71'*16+struct.pack('<2Q',k,x)+b'\x89'*48
    i=C.create_string_buffer(raw);sent=b'\x63'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=a(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+8:]==sent[pos+8:]+b'\0'
    return status,struct.unpack_from('<Q',o.raw,pos)[0]

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock=verify_sources();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);ps=PROVIDER.read_bytes();asrc=ADAPTER.read_bytes();ds=SQRT.read_bytes()
        d,d2,p,p2,x,x2=[td/f'{n}.o' for n in ('sqrt','sqrt_cold','provider','provider_cold','adapter','adapter_cold')]
        for raw,obj in [(ds,d),(ds,d2),(ps,p),(ps,p2),(asrc,x),(asrc,x2)]:make_obj(compiler,raw,obj)
        assert d.read_bytes()==d2.read_bytes() and p.read_bytes()==p2.read_bytes() and x.read_bytes()==x2.read_bytes()
        assert sha(d.read_bytes())==lock['hia_dependency']['object_sha256']
        assert not run(['nm','-u',d]).strip()
        assert run(['nm','-u',p]).decode().split()==['U',D]
        assert set(run(['nm','-u',x]).decode().split()[1::2])=={I,N}
        pr=run(['readelf','-Wr',p]).decode();ar=run(['readelf','-Wr',x]).decode()
        assert pr.count('R_X86_64_PLT32')==1 and pr.count(D)==1
        assert ar.count('R_X86_64_PLT32')==2 and ar.count(I)==ar.count(N)==1
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(s,d,p,x),link(s2,d2,p2,x2),link(s3,x2,p2,d2)]
        assert s.read_bytes()==s2.read_bytes()
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(p),str(x)],capture_output=True)
        assert miss.returncode!=0 and D.encode() in miss.stderr
        wrong=ps.replace(D.encode()+b'(u64)',D.encode()+b'(u32)')
        assert wrong!=ps and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        originals=refs(td)
        rng=random.Random(0x7316)
        values=list(range(65536))+[rng.randrange(1,10000001) for _ in range(2000)]
        nexts=list(range(8192))+[rng.randrange(1,1000001) for _ in range(500)]
        # Full-width selected exact composites whose floor sqrt is a known divisor,
        # avoiding any infeasible claim about the slow worst case.
        high=[]
        for m in ((1<<32)-1,(1<<31),(1<<31)+1,(1<<30)+17,123456789,987654321):
            for val in (m*m,m*(m+1)):
                assert 1<m<val<=U64 and val%m==0 and math.isqrt(val)==m
                high.append(val)
        assert U64%((1<<32)-1)==0
        high.append(U64)
        digest=hashlib.sha256()
        for j,(v,expected) in enumerate([(v,is_slow(v)) for v in values]+[(v,False) for v in high]):
            for f,_ in originals:assert f(v)==expected
            for f,_,sqrt,adapter in pairs:
                assert sqrt(v)==math.isqrt(v)
                assert f(v)==expected and checked(adapter,0,v,skew=j%8)==(0,int(expected))
            digest.update(struct.pack('<QQQ',0,v,int(expected)))
        nxt_expected=[(v,next_slow(v)) for v in nexts]+[(U64-1,U64),(U64,U64)]
        for j,(v,expected) in enumerate(nxt_expected):
            for _,f in originals:assert f(v)==expected
            for _,f,_,adapter in pairs:
                assert f(v)==expected and checked(adapter,1,v,skew=j%8)==(0,expected)
            digest.update(struct.pack('<QQQ',1,v,expected))
        for f,n,_,a in pairs:
            assert f(1) is True and n(0)==1 and not is_mathematical_prime(1)
        refusals=0
        for _,_,_,a in pairs:
            for k in (2,U64):
                assert checked(a,k,17)==(ERR,None);refusals+=1
            for il in (0,1,8,15,16,17,24,32):
                for ol in (0,1,7,8,9,16,24,32):
                    if(il,ol)==(16,8):continue
                    assert checked(a,0,17,il,ol)==(ERR,None);refusals+=1
        mutations=[
            (b'factor:bool = compare.eq(rem,zero)',b'factor:bool = compare.ne(rem,zero)',(0,4),0),
            (b'yes:bool = compare.eq(fy,f_one)',b'yes:bool = compare.le(fy,f_one)',(0,0),0),
            (b'block found(fx:u64)\n  ret(fx)',b'block found(fx:u64)\n  one_wrong:u64 = const() {"value":1}\n  wrong:u64 = int.sub.wrap(fx,one_wrong)\n  ret(wrong)',(1,2),3),
        ]
        for j,(before,after,row,expected) in enumerate(mutations):
            assert ps.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,ps.replace(before,after),m)
            _,_,_,a=link(td/f'm{j}.so',d,m,x)
            assert checked(a,*row)!=(0,expected)
        # Existing sqrt symbol replaced with a semantically wrong provider in an independent
        # temporary link only: real dependency and consumer parity must detect it.
        badsqrt=b'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_int_sqrt64_v1)
fn native_linux_int_sqrt64_v1(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  z:u64 = const() {"value":0}
  ret(z)
end
'''
        wrongdep=td/'wrong_sqrt.o';make_obj(compiler,badsqrt,wrongdep)
        _,_,_,bad=link(td/'wrong_sqrt.so',wrongdep,p,x)
        assert checked(bad,0,2)==(0,0) and checked(pairs[0][3],0,2)==(0,1)
        rec={'status':'PASS','scope':'ordinary original pure slow prime helper values and real existing sqrt dependency; no public cache',
          'provider_source_sha256':sha(ps),'adapter_source_sha256':sha(asrc),'compiler_sha256':PIN,
          'sqrt_source_sha256':sha(ds),'sqrt_object_sha256':sha(d.read_bytes()),'provider_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(x.read_bytes()),
          'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
          'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'predicate_rows':len(values)+len(high),'next_rows':len(nxt_expected),
          'selected_full_width_composite_rows':len(high),'selected_full_width_sentinel_rows':2,
          'original_nonmathematical_witness':{'slow_is_prime_number(1)':True,'slow_next_prime_number(0)':1},
          'typed_external_relocations':{D:'R_X86_64_PLT32',I:'R_X86_64_PLT32',N:'R_X86_64_PLT32'},
          'typed_mismatch_compile_refused':True,'missing_sqrt_link_refused':True,'wrong_sqrt_semantic_provider_detected':True,
          'no_write_refusal_calls':refusals,'compiled_mutants_detected':len(mutations),
          'transcript_sha256':digest.hexdigest(),'production_integration':False,'full_width_worst_case_performance_qualified':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
