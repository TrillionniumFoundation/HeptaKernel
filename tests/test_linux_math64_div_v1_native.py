#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""LP64 remaining division family ordinary HIA typed linkage with original C reference."""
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
PROVIDER=ROOT/'src/linux_math64_div_scalar_v1.hepta'
ADAPTER=ROOT/'src/linux_math64_div_values_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-math64-div-v1-linux-source-lock.json'
MASK=(1<<64)-1
MIN=-(1<<63);MAX=(1<<63)-1
NAMES=['native_linux_div64_u64_scalar_v1','native_linux_div64_u64_remainder_scalar_v1','native_linux_div_s64_scalar_v1','native_linux_div_s64_remainder_scalar_v1','native_linux_div64_s64_scalar_v1','native_linux_div64_s64_remainder_scalar_v1']
TYPES=[(C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint64),(C.c_int64,C.c_int32,C.c_int64,C.c_int32),(C.c_int64,C.c_int64,C.c_int64,C.c_int64)]

def original_source():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    item=lock['files'][0];b=(ROOT/item['path']).read_bytes()
    assert sha(b)==item['sha256']
    assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    raw=b.decode();lp=raw.split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0]
    names=['div64_u64_rem','div64_u64','div_s64_rem','div64_s64_rem','div64_s64','div_s64']
    defs=[re.search(r'static inline [us]64 '+name+r'\([^\n]*\)\n\{.*?\n\}',raw if name=='div_s64' else lp,re.S).group(0) for name in names]
    return '#include <stdint.h>\ntypedef uint64_t u64;typedef int64_t s64;typedef int32_t s32;\n_Static_assert(sizeof(long)==8,"LP64");\n'+'\n'.join(defs)+'\n'

def refs(td):
    base=original_source()
    wrappers='''u64 q0(u64 n,u64 d){return div64_u64(n,d);}
u64 qr0(u64 n,u64 d,u64*r){return div64_u64_rem(n,d,r);}
s64 q1(s64 n,s32 d){return div_s64(n,d);}
s64 qr1(s64 n,s32 d,s32*r){return div_s64_rem(n,d,r);}
s64 q2(s64 n,s64 d){return div64_s64(n,d);}
s64 qr2(s64 n,s64 d,s64*r){return div64_s64_rem(n,d,r);}
'''
    source=td/'ref.c';source.write_text(base+wrappers)
    profiles=[]
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(name+'.so');run(['gcc','-std=gnu11','-fPIC','-shared',*flags,source,'-o',p])
        l=C.CDLL(str(p));fs=[]
        for k,(nt,dt,qt,rt) in enumerate(TYPES):
            q=getattr(l,f'q{k}');qr=getattr(l,f'qr{k}')
            q.argtypes=[nt,dt];q.restype=qt
            qr.argtypes=[nt,dt,C.POINTER(rt)];qr.restype=qt
            fs.append((q,qr,rt))
        profiles.append(fs)
    ub=td/'ub.c'
    ub.write_text(base+'''#include <stdlib.h>
int main(int argc,char**argv){if(argc!=2)return 2;volatile s64 n=(-9223372036854775807L-1);volatile s64 z=0;volatile s64 m=-1;volatile u64 u=17;volatile u64 x;
switch(atoi(argv[1])){case 0:x=div64_u64(u,z);break;case 1:x=div_s64(n,z);break;case 2:x=div_s64(n,m);break;case 3:x=div64_s64(n,z);break;case 4:x=div64_s64(n,m);break;default:return 3;}(void)x;return 0;}
''')
    exe=td/'ub';run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined',ub,'-o',exe])
    for k in range(5):
        p=S.run([str(exe),str(k)],capture_output=True);assert p.returncode!=0 and b'runtime error' in p.stderr
    return profiles

def make_obj(compiler,src,obj):
    obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    l=C.CDLL(str(path));fs=[]
    for k,(nt,dt,qt,rt) in enumerate(TYPES):
        q=getattr(l,NAMES[k*2]);r=getattr(l,NAMES[k*2+1])
        q.argtypes=[nt,dt];q.restype=qt
        r.argtypes=[nt,dt];r.restype=rt
        fs.append((q,r))
    a=l.native_linux_math64_div_values_v1
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return fs,a

def checked(f,k,n,d,il=24,ol=16,skew=0):
    raw=b'\x65'*16+struct.pack('<3Q',k&MASK,n&MASK,d&MASK)+b'\x38'*40
    i=C.create_string_buffer(raw);sent=b'\xa5'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,pos)

def expected(k,n,d):
    if k==0:return divmod(n,d)
    q=abs(n)//abs(d)
    if (n<0)!=(d<0):q=-q
    return q,n-q*d

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    a=ap.parse_args();compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    a.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as name:
        td=Path(name);pr=PROVIDER.read_bytes();ar=ADAPTER.read_bytes()
        p,p2,x,x2=[td/f'{i}.o' for i in ('provider','provider_cold','adapter','adapter_cold')]
        for raw,op in [(pr,p),(pr,p2),(ar,x),(ar,x2)]:make_obj(compiler,raw,op)
        assert p.read_bytes()==p2.read_bytes() and x.read_bytes()==x2.read_bytes()
        assert not run(['nm','-u',p]).strip()
        assert set(run(['nm','-u',x]).decode().split()[1::2])==set(NAMES)
        rel=run(['readelf','-Wr',x]).decode();assert rel.count('R_X86_64_PLT32')==len(NAMES)
        for name in NAMES:assert rel.count(name)==1
        s,s2,s3=[td/f'{k}.so' for k in ('linked','cold','reverse')]
        ff=[link(s,p,x),link(s2,p2,x2),link(s3,x2,p2)]
        assert s.read_bytes()==s2.read_bytes()
        originals=refs(td)
        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(x)],capture_output=True)
        assert missing.returncode!=0 and all(n.encode() in missing.stderr for n in NAMES)
        wrong=ar.replace(NAMES[0].encode()+b'(u64,u64)',NAMES[0].encode()+b'(u64,u32)')
        assert wrong!=ar and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        unsigned={0,1,2,3,MASK,MASK-1}
        signed={MIN,MIN+1,-1,0,1,2,-2,MAX,MAX-1}
        signed32={-(1<<31),-(1<<31)+1,-1,0,1,2,-2,(1<<31)-1}
        for k in range(64):
            unsigned.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1) if 0<=v<=MASK)
            signed.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1,-(1<<k)-1,-(1<<k),-(1<<k)+1) if MIN<=v<=MAX)
            signed32.update(v for v in signed if -(1<<31)<=v<(1<<31))
        rng=random.Random(0xD16464)
        corpus=[]
        for k,(ns,ds) in enumerate([(unsigned,unsigned),(signed,signed32),(signed,signed)]):
            rows=[(k,n,d) for n,d in itertools.product(sorted(ns),sorted(ds)) if d!=0 and not(k and n==MIN and d==-1)]
            for _ in range(30000):
                n=rng.getrandbits(64) if k==0 else rng.randrange(MIN,MAX+1)
                d=rng.randrange(1,MASK+1) if k==0 else (rng.randrange(-(1<<31),1<<31) if k==1 else rng.randrange(MIN,MAX+1))
                if d!=0 and not(k and n==MIN and d==-1):rows.append((k,n,d))
            corpus.extend(rows)
        digest=hashlib.sha256();counts=[0,0,0]
        for j,(k,n,d) in enumerate(corpus):
            want=expected(k,n,d)
            assert want[0]*d+want[1]==n and abs(want[1])<abs(d) and (want[1]==0 or (want[1]<0)==(n<0))
            encoded=tuple(v&MASK for v in want)
            for profile in originals:
                q,qr,rt=profile[k];r=rt()
                assert q(n,d)==qr(n,d,C.byref(r))==want[0] and r.value==want[1]
            for fs,fn in ff:
                q,r=fs[k];assert (q(n,d),r(n,d))==want
                assert checked(fn,k,n,d,skew=j%8)==(0,encoded)
            counts[k]+=1;digest.update(struct.pack('<5Q',k,n&MASK,d&MASK,*encoded))
        refusals=0
        bad=[(0,17,0),(1,-17,0),(1,MIN,-1),(2,-17,0),(2,MIN,-1),(1,17,1<<31),(1,17,-(1<<31)-1),(1,17,0xffffffff),(1,17,1<<32),(3,17,1),(MASK,17,1)]
        for _,fn in ff:
            for inp in bad:
                assert checked(fn,*inp)==(ERR,None);refusals+=1
            for il in (0,1,8,16,23,24,25,32):
                for ol in (0,1,8,15,16,17,24,32):
                    if (il,ol)==(24,16):continue
                    assert checked(fn,0,MASK,7,il,ol)==(ERR,None);refusals+=1
        # Wrong same-name provider variants, including signed remainder sign inversion.
        mutations=[
            (b'q:u64 = int.div.checked(n,d)\n  ret(q)',b'q:u64 = int.div.checked(n,d)\n  ret(d)',(0,19,3),(0,9,3)),
            (b'r:i64 = int.sub.wrap(n,prod)\n  r32:i32',b'r:i64 = int.sub.wrap(prod,n)\n  r32:i32',(1,-19,3),(1,-18,3)),
            (b'r:i64 = int.sub.wrap(n,prod)\n  ret(r)',b'r:i64 = int.sub.wrap(prod,n)\n  ret(r)',(2,-19,3),(2,-18,3)),
        ]
        for j,(before,after,badrow,goodrow) in enumerate(mutations):
            assert pr.count(before)==1
            mut=td/f'm{j}.o';make_obj(compiler,pr.replace(before,after),mut)
            _,m=link(td/f'm{j}.so',mut,x)
            assert checked(m,*badrow)!=(0,tuple(v&MASK for v in expected(*badrow)))
            assert checked(m,*goodrow)==(0,tuple(v&MASK for v in expected(*goodrow)))
        rec={'status':'PASS','scope':'ordinary original LP64 unsigned and signed math64 division values through six typed scalar exports',
           'provider_source_sha256':sha(pr),'adapter_source_sha256':sha(ar),'compiler_sha256':PIN,
           'provider_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(x.read_bytes()),
           'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
           'typed_external_relocations':dict.fromkeys(NAMES,'R_X86_64_PLT32'),'typed_mismatch_compile_refused':True,'missing_provider_link_refused':True,
           'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'original_ub_control_processes':5,
           'valid_rows_by_kind':dict(zip(['u64/u64','i64/i32','i64/i64'],counts)),'valid_rows':sum(counts),
           'no_write_refusal_calls':refusals,'compiled_mutants_detected':len(mutations),
           'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))

if __name__=='__main__':main()
