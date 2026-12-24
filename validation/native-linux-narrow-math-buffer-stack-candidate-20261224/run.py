#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original generic narrow 96-bit multiply/divide modulo and x86 fitting domain."""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import random
import re
import resource
import signal
import struct
import subprocess as S
import tempfile
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tests"))
from test_linux_int_pow_v1_native import sha,run,PIN,ERR
from test_linux_wide_mul_div_v1_native import originals_source

ROOT=Path(__file__).resolve().parents[2]
PROVIDER=ROOT/'src/linux_narrow_math_scalar_v1.hepta'
OLD=ROOT/'src/linux_narrow_math_values_v1.hepta'
ADAPTER=Path(__file__).with_name('candidate.hepta')
LOCK=ROOT/'compatibility/native-linux-narrow-math-v1-linux-source-lock.json'
D='native_linux_div_u64_scalar_v1';R='native_linux_div_u64_remainder_scalar_v1'
M='native_linux_mul_u32_u32_scalar_v1';A='native_linux_add_u64_u32_scalar_v1'
Q='native_linux_mul_u64_u32_div_scalar_v1';F='native_linux_mul_u64_u32_div_fit_scalar_v1'
U32=(1<<32)-1;U64=(1<<64)-1

def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    raw={}
    for item in lock['files']+[lock['hia_dependency']]:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
        if 'upstream_path' in item:raw[item['upstream_path']]=b.decode()
    return lock,raw

def c_source():
    lock,raw=verify_lock();h=raw['include/linux/math64.h']
    funcs=[re.search(r'static inline u64 '+name+r'\([^\n]*\)\n\{.*?\n\}',h,re.S).group(0) for name in ('mul_u32_u32','add_u64_u32','mul_u64_u32_div')]
    macro=raw['include/asm-generic/div64.h'].split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0]
    macro=macro[macro.index('# define do_div('):]
    generic='#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n'+macro+'\n'+'\n'.join(funcs)+'\n'
    generic+='u64 q_ref(u64 a,u32 b,u32 d){return mul_u64_u32_div(a,b,d);}\nu64 mul_ref(u32 a,u32 b){return mul_u32_u32(a,b);}\nu64 add_ref(u64 a,u32 b){return add_u64_u32(a,b);}\n'
    arch=raw['arch/x86/include/asm/div64.h']
    wrap=re.search(r'static inline u64 mul_u64_u32_div\([^\n]*\)\n\{.*?\n\}',arch,re.S).group(0)
    x86=originals_source()[1]+wrap+'\nu64 q_ref(u64 a,u32 b,u32 d){return mul_u64_u32_div(a,b,d);}\n'
    return generic,x86

def refs(td):
    generic,x86=c_source();profiles=[]
    for mode,code in enumerate((generic,x86)):
        src=td/f'original_{mode}.c';src.write_text(code);fs=[]
        for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
            p=td/f'orig_{mode}_{name}.so';run(['gcc','-shared','-fPIC','-std=gnu11',*flags,src,'-o',p])
            l=C.CDLL(str(p));q=l.q_ref;q.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];q.restype=C.c_uint64
            if mode==0:
                m=l.mul_ref;a=l.add_ref
                m.argtypes=[C.c_uint32,C.c_uint32];m.restype=C.c_uint64
                a.argtypes=[C.c_uint64,C.c_uint32];a.restype=C.c_uint64
                fs.append((q,m,a))
            else:fs.append(q)
        profiles.append(fs)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    gb=td/'generic_bad.c';gb.write_text(generic+'int main(void){volatile u32 zero=0;volatile u64 x=q_ref(1,1,zero);(void)x;return 0;}\n')
    gp=td/'generic_bad';run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined',gb,'-o',gp])
    z=S.run([str(gp)],capture_output=True);assert z.returncode!=0 and b'division by zero' in z.stderr
    xb=td/'x86_bad.c';xb.write_text(x86+'int main(int argc,char**argv){if(argc!=2)return 2;volatile u32 zero=0,one=1;volatile u64 x=0;if(argv[1][0]==\'0\')x=q_ref(1,1,zero);else x=q_ref(UINT64_MAX,UINT32_MAX,one);(void)x;return 0;}\n')
    xp=td/'x86_bad';run(['gcc','-O2',xb,'-o',xp])
    for i in (0,1):
        z=S.run([str(xp),str(i)],capture_output=True);assert z.returncode==-signal.SIGFPE
    return profiles

def make_obj(compiler,raw,obj):
    obj.write_bytes(run([compiler],input=raw,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    l=C.CDLL(str(path));q=getattr(l,Q);f=getattr(l,F);m=getattr(l,M);a=getattr(l,A);v=l.native_linux_narrow_math_values_v1
    for g in (q,f):g.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32]
    q.restype=C.c_uint64;f.restype=C.c_bool
    m.argtypes=[C.c_uint32,C.c_uint32];m.restype=C.c_uint64
    a.argtypes=[C.c_uint64,C.c_uint32];a.restype=C.c_uint64
    v.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];v.restype=C.c_uint64
    return q,f,m,a,v

def checked(f,k,a,b,d,il=32,ol=16,skew=0):
    raw=b'\x56'*16+struct.pack('<4Q',k,a,b,d)+b'\x81'*48
    i=C.create_string_buffer(raw);sent=b'\xbd'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,pos)

def model(k,a,b,d):
    if k>3 or b>U32 or d>U32:return ERR,None
    if k<2:
        if d==0:return ERR,None
        q=a*b//d
        if q>U64:
            return (0,(q&U64,1)) if k==0 else (ERR,None)
        return 0,(q,0)
    if d or (k==2 and a>U32):return ERR,None
    return 0,((a*b if k==2 else a+b)&U64,0)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock,_=verify_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);ps=PROVIDER.read_bytes();ad=ADAPTER.read_bytes();ds=(ROOT/lock['hia_dependency']['path']).read_bytes()
        dep_obj,dep_cold,p,p2,x,x2=[td/f'{n}.o' for n in ('div','div_cold','provider','provider_cold','adapter','adapter_cold')]
        for raw,obj in [(ds,dep_obj),(ds,dep_cold),(ps,p),(ps,p2),(ad,x),(ad,x2)]:make_obj(compiler,raw,obj)
        assert dep_obj.read_bytes()==dep_cold.read_bytes() and p.read_bytes()==p2.read_bytes() and x.read_bytes()==x2.read_bytes()
        assert sha(dep_obj.read_bytes())==lock['hia_dependency']['object_sha256']
        assert set(run(['nm','-u',p]).decode().split()[1::2])=={D,R}
        assert set(run(['nm','-u',x]).decode().split()[1::2])=={M,A,Q,F}
        relp=run(['readelf','-Wr',p]).decode();relx=run(['readelf','-Wr',x]).decode()
        assert relp.count('R_X86_64_PLT32')==4 and relp.count(D)==3 and relp.count(R)==1
        assert relx.count('R_X86_64_PLT32')==4 and relx.count(Q)==1 and all(relx.count(n)==1 for n in (M,A,F))
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(s,dep_obj,p,x),link(s2,dep_cold,p2,x2),link(s3,x2,p2,dep_cold)]
        assert s.read_bytes()==s2.read_bytes()
        oldo=td/'old.o';make_obj(compiler,OLD.read_bytes(),oldo)
        pairs.append(link(td/'old.so',dep_obj,p,oldo))
        guard_rows=bytearray()
        def record(k,a,b,d,il=32,ol=16):
            status,v=model(k,a,b,d) if (il,ol)==(32,16) else (ERR,None)
            guard_rows.extend(struct.pack('<9Q',k,a,b,d,il,ol,status,*(v if v is not None else (0,0))))

        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(p),str(x)],capture_output=True)
        assert missing.returncode!=0 and D.encode() in missing.stderr and R.encode() in missing.stderr
        wrong=ps.replace(D.encode()+b'(u64,u32)',D.encode()+b'(u64,u64)')
        assert wrong!=ps and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        generic,arch=refs(td)
        rng=random.Random(0x32D1)
        ae=[0,1,2,3,U32-1,U32,U32+1,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
        be=[0,1,2,3,(1<<31)-1,1<<31,(1<<31)+1,U32-1,U32]
        corpus=[(a,b,d) for a,b,d in itertools.product(ae,be,be) if d]
        corpus.extend((rng.getrandbits(64),rng.getrandbits(32),rng.randrange(1,U32+1)) for _ in range(40000))
        for _ in range(4000):
            a=rng.getrandbits(64);mul=rng.getrandbits(32);hi=(a*mul)>>64
            corpus.extend((a,mul,d) for d in (hi-1,hi,hi+1,U32) if 1<=d<=U32)
        digest=hashlib.sha256();fit_count=over_count=0
        for j,row in enumerate(corpus):
            a,b,d=row;exact=a*b//d;fit=exact<=U64
            for q,_,_ in generic:assert q(*row)==(exact&U64)
            if fit:
                for q in arch:assert q(*row)==exact
                fit_count+=1
            else:over_count+=1
            for q,f,_,_,v in pairs:
                assert q(*row)==(exact&U64) and f(*row)==fit
                assert checked(v,0,*row,skew=j%8)==model(0,*row)
                assert checked(v,1,*row,skew=j%8)==model(1,*row)
            record(0,*row);record(1,*row)
            digest.update(struct.pack('<5Q',*row,exact&U64,int(not fit)))
        counts=[]
        for k in (2,3):
            rows=[(a,b) for a,b in itertools.product(be if k==2 else ae,be)]
            rows.extend((rng.getrandbits(32 if k==2 else 64),rng.getrandbits(32)) for _ in range(20000))
            for j,(a,b) in enumerate(rows):
                want=model(k,a,b,0)[1][0]
                for _,m,adf in generic:assert (m if k==2 else adf)(a,b)==want
                for _,_,m,adf,v in pairs:
                    assert (m if k==2 else adf)(a,b)==want
                    assert checked(v,k,a,b,0,skew=j%8)==(0,(want,0))
                record(k,a,b,0)
                digest.update(struct.pack('<4Q',k,a,b,want))
            counts.append(len(rows))
        witness=(U64,U32,1);w=U64*U32
        assert w>U64 and model(0,*witness)==(0,(w&U64,1)) and model(1,*witness)==(ERR,None)
        for q,_,_ in generic:assert q(*witness)==w&U64
        refusals=0
        for _,f,_,_,v in pairs:
            assert f(123,3,0) is False
            for row in [(0,1,2,0),(1,1,2,0),(0,1,1<<32,1),(1,1,1,1<<32),(3,1,1,1),(2,1<<32,1,0),(4,1,1,0)]:
                assert checked(v,*row)==(ERR,None);refusals+=1
                if v is pairs[0][4]:record(*row)
            for il in (0,1,8,24,31,32,33,40):
                for ol in (0,1,8,15,16,17,24,32):
                    if(il,ol)==(32,16):continue
                    assert checked(v,0,7,3,2,il,ol)==(ERR,None);refusals+=1
                    if v is pairs[0][4]:record(0,7,3,2,il,ol)
        mutations=[
            (b'hi:u64 = int.add.wrap(p,carry)',b'hi:u64 = int.sub.wrap(p,carry)',(0,U64,U32,7)),
            (b'fits:bool = compare.le(q,max)',b'fits:bool = compare.lt(q,max)',(1,U64,1,1)),
            (b'sum:u64 = int.add.wrap(a,bw)',b'sum:u64 = int.sub.wrap(a,bw)',(3,7,3,0)),
            (b'p:u64 = int.mul.wrap(aw,bw)',b'p:u64 = int.add.wrap(aw,bw)',(2,7,3,0)),
        ]
        for j,(before,after,row) in enumerate(mutations):
            assert ps.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,ps.replace(before,after),m)
            _,_,_,_,v=link(td/f'm{j}.so',dep_obj,m,x)
            assert checked(v,*row)!=model(*row)
        newmut=[(b'allowed:bool = bool.or(fits,generic)',b'allowed:bool = bool.and(fits,generic)',(1,7,3,2)),(b'branch qf write(qo,q,qzero) write(qo,q,oneflag)',b'branch qf write(qo,q,oneflag) write(qo,q,qzero)',(0,7,3,2)),(b'branch reserved simple(so,sk,sa,sb) invalid()',b'branch reserved invalid() simple(so,sk,sa,sb)',(3,7,3,0))]
        for j,(before,after,row) in enumerate(newmut):
            assert ad.count(before)==1
            mo=td/f'ad_mut{j}.o';make_obj(compiler,ad.replace(before,after),mo)
            _,_,_,_,v=link(td/f'ad_mut{j}.so',dep_obj,p,mo)
            assert checked(v,*row)!=model(*row)
        (args.build/'guard-rows.bin').write_bytes(guard_rows)
        rec={'status':'PASS','scope':'ordinary original generic narrow 96-bit mul/div modulo and x86 fitting domain, two primitive helpers',
           'provider_source_sha256':sha(ps),'adapter_source_sha256':sha(ad),'compiler_sha256':PIN,
           'dependency_object_sha256':sha(dep_obj.read_bytes()),'provider_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(x.read_bytes()),
           'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
           'original_profiles':['generic GCC O0/O2/UBSan','x86 defined GCC O0/O2/UBSan'],'generic_div_rows':len(corpus),'x86_defined_div_rows':fit_count,'generic_modulo_overflow_rows':over_count,
           'x86_overflow_no_write_calls':over_count*3,'mul_u32_rows':counts[0],'add_u64_u32_rows':counts[1],
           'original_generic_zero_ubsan_process':1,'original_x86_numeric_fault_processes':2,'other_no_write_refusal_calls':refusals,
           'typed_external_relocations':{D:3,R:1,M:1,A:1,Q:1,F:1},'typed_mismatch_compile_refused':True,'missing_provider_link_refused':True,
           'compiled_mutants_detected':len(mutations)+len(newmut),'old_adapter_object_sha256':sha(oldo.read_bytes()),'guard_rows':len(guard_rows)//72,'guard_rows_sha256':sha(guard_rows),'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
