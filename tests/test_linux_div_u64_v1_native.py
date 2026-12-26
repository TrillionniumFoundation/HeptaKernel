#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned ordinary x86-64 LP64 quotient/remainder and actual typed import linkage."""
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
from test_linux_int_pow_v1_native import sha,run,PIN,ERR

ROOT=Path(__file__).resolve().parents[1]
PROVIDER=ROOT/'src/linux_div_u64_scalar_v1.hepta'
ADAPTER=ROOT/'src/linux_div_u64_values_v1.hepta'
REF=ROOT/'tests/linux_reference/div_u64_locked/include/linux/math64.h'
LOCK=ROOT/'compatibility/native-linux-div-u64-v1-linux-source-lock.json'
P='native_linux_div_u64_scalar_v1'
R='native_linux_div_u64_remainder_scalar_v1'
A='native_linux_div_u64_values_v1'
U64=(1<<64)-1
U32=(1<<32)-1

def locked_source():
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    b=REF.read_bytes();item=lock['files'][0]
    assert sha(b)==item['sha256']
    assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    raw=b.decode()
    assert '#if BITS_PER_LONG == 64' in raw
    lp64=raw.split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0]
    rem=re.search(r'static inline u64 div_u64_rem\([^\n]*\)\n\{.*?\n\}',lp64,re.S).group(0)
    quot=re.search(r'static inline u64 div_u64\([^\n]*\)\n\{.*?\n\}',raw,re.S).group(0)
    return '#include <stdint.h>\ntypedef uint64_t u64; typedef uint32_t u32;\n_Static_assert(sizeof(long)==8,"LP64");\n'+rem+'\n'+quot+'\n'

def c_oracles(td):
    original=td/'original.c'
    original.write_text(locked_source()+'\nu64 q_ref(u64 a,u32 b){return div_u64(a,b);}\nu64 qr_ref(u64 a,u32 b,u32*r){return div_u64_rem(a,b,r);}\n')
    result=[]
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(name+'.so')
        run(['gcc','-std=gnu11','-fPIC','-shared',*flags,original,'-o',p])
        l=C.CDLL(str(p))
        q=l.q_ref;qr=l.qr_ref
        q.argtypes=[C.c_uint64,C.c_uint32];q.restype=C.c_uint64
        qr.argtypes=[C.c_uint64,C.c_uint32,C.POINTER(C.c_uint32)];qr.restype=C.c_uint64
        result.append((q,qr))
    ub=td/'ub.c';ub.write_text(locked_source()+'\nint main(void){volatile u32 d=0;volatile u64 q=div_u64(17,d);(void)q;return 0;}\n')
    exe=td/'ub'
    run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined',ub,'-o',exe])
    z=S.run([str(exe)],capture_output=True)
    assert z.returncode!=0 and b'division by zero' in z.stderr
    return result

def make_obj(compiler,src,obj):
    obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(so,*objects):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objects])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    l=C.CDLL(str(so))
    q=getattr(l,P);r=getattr(l,R);a=getattr(l,A)
    q.argtypes=[C.c_uint64,C.c_uint32];q.restype=C.c_uint64
    r.argtypes=[C.c_uint64,C.c_uint32];r.restype=C.c_uint32
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return q,r,a

def checked(fn,n,d,il=16,ol=16,skew=0):
    raw=b'\x65'*16+struct.pack('<2Q',n,d)+b'\x3a'*32
    i=C.create_string_buffer(raw)
    sent=b'\x88'*64
    o=C.create_string_buffer(sent);pos=8+skew
    status=fn(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0'
        return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,pos)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    a=ap.parse_args();compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    a.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as tmp:
        td=Path(tmp);provider=PROVIDER.read_bytes();adapter=ADAPTER.read_bytes()
        p=td/'provider.o';p2=td/'provider_cold.o';x=td/'adapter.o';x2=td/'adapter_cold.o'
        for src,obj in [(provider,p),(provider,p2),(adapter,x),(adapter,x2)]:make_obj(compiler,src,obj)
        assert p.read_bytes()==p2.read_bytes() and x.read_bytes()==x2.read_bytes()
        assert not run(['nm','-u',p]).strip()
        undefined=set(run(['nm','-u',x]).decode().split()[1::2])
        assert undefined=={P,R}
        rel=run(['readelf','-Wr',x]).decode()
        assert rel.count('R_X86_64_PLT32')==2 and rel.count(P)==1 and rel.count(R)==1
        s=td/'linked.so';s2=td/'cold.so';s3=td/'reverse.so'
        q,r,f=link(s,p,x);q2,r2,f2=link(s2,p2,x2);q3,r3,f3=link(s3,x2,p2)
        assert s.read_bytes()==s2.read_bytes()
        refs=c_oracles(td)
        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(x)],capture_output=True)
        assert missing.returncode!=0 and P.encode() in missing.stderr and R.encode() in missing.stderr
        changed=adapter.replace(P.encode()+b'(u64,u32)',P.encode()+b'(u64,u64)')
        assert changed!=adapter
        wrong_type=S.run([str(compiler)],input=changed,env={'PATH':''},capture_output=True)
        assert wrong_type.returncode!=0
        divisors={1,2,3,5,7,U32,U32-1}
        for bit in range(32):divisors.update(v for v in ((1<<bit)-1,1<<bit,(1<<bit)+1) if 1<=v<=U32)
        dividends={0,1,2,3,U64,U64-1}
        for bit in range(64):dividends.update(v for v in ((1<<bit)-1,1<<bit,(1<<bit)+1) if 0<=v<=U64)
        corpus=list(itertools.product(sorted(dividends),sorted(divisors)))
        for d in sorted(divisors):
            qmax=U64//d
            for k in (0,1,2,3,1<<16,1<<31,qmax-2,qmax-1,qmax):
                if 0<=k<=qmax:
                    corpus.extend((n,d) for n in (k*d-1,k*d,k*d+1,k*d+d-1) if 0<=n<=U64)
        rng=random.Random(0xD164)
        corpus.extend((rng.getrandbits(64),rng.randrange(1,U32+1)) for _ in range(40000))
        corpus.extend((rng.getrandbits(64),rng.randrange(1,256)) for _ in range(10000))
        digest=hashlib.sha256()
        for j,(n,d) in enumerate(corpus):
            want=divmod(n,d)
            assert want[0]*d+want[1]==n and 0<=want[1]<d
            for cq,cqr in refs:
                remainder=C.c_uint32(0x83)
                assert cq(n,d)==cqr(n,d,C.byref(remainder))==want[0] and remainder.value==want[1]
            for nq,nr,fn in ((q,r,f),(q2,r2,f2),(q3,r3,f3)):
                assert (nq(n,d),nr(n,d))==want and checked(fn,n,d,skew=j%8)==(0,want)
            digest.update(struct.pack('<QIQI',n,d,*want))
        refusals=0
        for fn in (f,f2,f3):
            for il in (0,1,8,15,16,17,24,32):
                for ol in (0,1,8,15,16,17,24,32):
                    if (il,ol)==(16,16):continue
                    assert checked(fn,U64,7,il,ol)==(ERR,None);refusals+=1
            for bad in (0,1<<32,(1<<32)+1,1<<63,U64):
                assert checked(fn,U64,bad)==(ERR,None);refusals+=1
        mutations=[
            (b'ret(q)',b'ret(d)',(19,3),(9,3)),
            (b'int.sub.wrap(dividend,product)',b'int.add.wrap(dividend,product)',(19,3),(1,3)),
        ]
        for j,(before,after,bad,good) in enumerate(mutations):
            assert provider.count(before)==1
            mutant=td/f'mut{j}.o';make_obj(compiler,provider.replace(before,after),mutant)
            _,_,m=link(td/f'mut{j}.so',mutant,x)
            assert checked(m,*bad)!=(0,divmod(*bad))
            assert checked(m,*good)==(0,divmod(*good))
        record={'status':'PASS','scope':'ordinary LP64 div_u64 quotient and div_u64_rem value provider linked through typed adapter',
           'provider_source_sha256':sha(provider),'adapter_source_sha256':sha(adapter),'compiler_sha256':PIN,
           'provider_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(x.read_bytes()),
           'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
           'typed_external_relocations':{P:'R_X86_64_PLT32',R:'R_X86_64_PLT32'},
           'typed_mismatch_compile_refused':True,'missing_provider_link_refused':True,
           'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'zero_divisor_original_ubsan_refusal':True,
           'valid_rows':len(corpus),'adapter_no_write_refusal_calls':refusals,'compiled_mutants_detected':len(mutations),
           'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    print(json.dumps(record,sort_keys=True))

if __name__=='__main__':main()
