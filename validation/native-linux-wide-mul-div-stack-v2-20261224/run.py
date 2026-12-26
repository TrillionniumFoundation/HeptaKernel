#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact wide unsigned mul-add-div: generic saturation vs original x86 defined quotient."""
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

ROOT=Path(__file__).resolve().parents[2]
OLD_PROVIDER=ROOT/'src/linux_wide_mul_div_scalar_v1.hepta'
PROVIDER=Path(__file__).with_name('candidate.hepta')
OLD_ADAPTER=ROOT/'src/linux_wide_mul_div_values_v1.hepta'
ADAPTER=ROOT/'validation/native-linux-wide-mul-div-buffer-stack-candidate-20261224/candidate.hepta'
LOCK=ROOT/'compatibility/native-linux-wide-mul-div-v1-linux-source-lock.json'
G='native_linux_mul_u64_add_u64_div_u64_generic_scalar_v1'
F='native_linux_mul_u64_add_u64_div_u64_fit_scalar_v1'
Q='native_linux_mul_u64_u64_div_u64_scalar_v1'
U64=(1<<64)-1

def originals_source():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    raw={}
    for item in lock['files']:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
        raw[item['upstream_path']]=b.decode()
    header=raw['include/linux/math64.h']
    helpers=[re.search(r'static inline u64 '+name+r'\([^\n]*\)\n\{.*?\n\}',header,re.S).group(0) for name in ('div64_u64','mul_u32_u32','add_u64_u32')]
    div=raw['lib/math/div64.c']
    section=div[div.index('#if !defined(mul_u64_add_u64_div_u64) || defined(test_mul_u64_add_u64_div_u64)'):]
    base='''#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef unsigned __int128 u128;
_Static_assert(sizeof(long)==8,"LP64");
#define unlikely(x) (x)
#define statically_true(x) (__builtin_constant_p(x) && (x))
#define OPTIMIZER_HIDE_VAR(v) __asm__("" : "+r" (v))
#define EXPORT_SYMBOL(x)
'''
    generic=base+'\n'.join(helpers)+'\n'+section
    x86=re.search(r'static inline u64 mul_u64_add_u64_div_u64\([^\n]*\)\n\{.*?\n\}',raw['arch/x86/include/asm/div64.h'],re.S).group(0)
    x86=base+x86+'\nu64 x86_original(u64 a,u64 b,u64 c,u64 d){return mul_u64_add_u64_div_u64(a,b,c,d);}\n'
    return generic,x86

def refs(td):
    gen,x86=originals_source()
    gsrc=td/'generic.c';gsrc.write_text(gen)
    xsrc=td/'x86.c';xsrc.write_text(x86)
    gs=[];xs=[]
    profiles=[
      ('generic128_O0',['-O0']),('generic128_O2',['-O2']),('generic128_ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined']),
      ('generic32_O2',['-O2','-Dtest_mul_u64_add_u64_div_u64']),('generic32_ubsan',['-O2','-Dtest_mul_u64_add_u64_div_u64','-fsanitize=undefined','-fno-sanitize-recover=undefined']),
      ('generic16_O2',['-O2','-Dtest_mul_u64_add_u64_div_u64','-DBITS_PER_ITER=16']),('generic16_ubsan',['-O2','-Dtest_mul_u64_add_u64_div_u64','-DBITS_PER_ITER=16','-fsanitize=undefined','-fno-sanitize-recover=undefined'])
    ]
    for name,flags in profiles:
        so=td/(name+'.so');run(['gcc','-std=gnu11','-shared','-fPIC',*flags,gsrc,'-o',so])
        f=C.CDLL(str(so)).mul_u64_add_u64_div_u64;f.argtypes=[C.c_uint64]*4;f.restype=C.c_uint64;gs.append(f)
    for name,flags in [('x86_O0',['-O0']),('x86_O2',['-O2']),('x86_ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        so=td/(name+'.so');run(['gcc','-std=gnu11','-shared','-fPIC',*flags,xsrc,'-o',so])
        f=C.CDLL(str(so)).x86_original;f.argtypes=[C.c_uint64]*4;f.restype=C.c_uint64;xs.append(f)
    # No core files: intentionally invalid original arithmetic is confined to child processes.
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    ub=td/'gen_ub.c';ub.write_text(gen+'''#include <stdlib.h>
int main(int argc,char**argv){if(argc!=2)return 2;volatile u64 z=0;volatile u64 x=0;switch(atoi(argv[1])){case 0:x=mul_u64_add_u64_div_u64(1,1,0,z);break;case 1:x=mul_u64_add_u64_div_u64(UINT64_MAX,UINT64_MAX,0,z);break;default:return 3;}(void)x;return 0;}
''')
    exe=td/'gen_ub';run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined',ub,'-o',exe])
    for i in range(2):
        r=S.run([str(exe),str(i)],capture_output=True);assert r.returncode!=0 and b'runtime error' in r.stderr,(i,r.stderr)
    xb=td/'x86_ub.c';xb.write_text(x86+'''#include <stdlib.h>
int main(int argc,char**argv){if(argc!=2)return 2;volatile u64 z=0;volatile u64 one=1;volatile u64 x=0;switch(atoi(argv[1])){case 0:x=x86_original(1,1,0,z);break;case 1:x=x86_original(UINT64_MAX,UINT64_MAX,0,one);break;default:return 3;}(void)x;return 0;}
''')
    exe2=td/'x86_ub';run(['gcc','-O2',xb,'-o',exe2])
    for i in range(2):
        r=S.run([str(exe2),str(i)],capture_output=True);assert r.returncode==-signal.SIGFPE,(i,r.returncode)
    return gs,xs,[n for n,_ in profiles]

def make_obj(compiler,src,obj):
    obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    l=C.CDLL(str(path));g=getattr(l,G);f=getattr(l,F);q=getattr(l,Q);a=l.native_linux_wide_mul_div_values_v1
    g.argtypes=[C.c_uint64]*4;g.restype=C.c_uint64
    f.argtypes=[C.c_uint64]*4;f.restype=C.c_bool
    q.argtypes=[C.c_uint64]*3;q.restype=C.c_uint64
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return g,f,q,a

def checked(f,mode,a,b,c,d,il=40,ol=16,skew=0):
    raw=b'\x13'*16+struct.pack('<5Q',mode,a,b,c,d)+b'\x71'*48
    i=C.create_string_buffer(raw);sent=b'\x89'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,pos)

def model(mode,a,b,c,d):
    if d==0 or mode not in (0,1):return ERR,None
    q=(a*b+c)//d
    if q>U64:return (0,(U64,1)) if mode==0 else (ERR,None)
    return 0,(q,0)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);ps=PROVIDER.read_bytes();ad=ADAPTER.read_bytes()
        p,p2,x,x2=[td/f'{s}.o' for s in ('provider','provider_cold','adapter','adapter_cold')]
        for raw,obj in [(ps,p),(ps,p2),(ad,x),(ad,x2)]:make_obj(compiler,raw,obj)
        assert p.read_bytes()==p2.read_bytes() and x.read_bytes()==x2.read_bytes()
        assert not run(['nm','-u',p]).strip()
        assert set(run(['nm','-u',x]).decode().split()[1::2])=={G,F}
        rel=run(['readelf','-Wr',x]).decode()
        assert rel.count('R_X86_64_PLT32')==2 and rel.count(G)==1 and rel.count(F)==1
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(s,p,x),link(s2,p2,x2),link(s3,x2,p2)]
        assert s.read_bytes()==s2.read_bytes()
        po,ao=td/'oldp.o',td/'olda.o';make_obj(compiler,OLD_PROVIDER.read_bytes(),po);make_obj(compiler,OLD_ADAPTER.read_bytes(),ao)
        pairs.append(link(td/'old.so',po,ao))
        guard_rows=bytearray()
        def record(mode,a,b,c,d,il=40,ol=16):
            status,v=model(mode,a,b,c,d) if (il,ol)==(40,16) else (ERR,None)
            guard_rows.extend(struct.pack('<10Q',mode,a,b,c,d,il,ol,status,*(v if v is not None else (0,0))))

        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(x)],capture_output=True)
        assert missing.returncode!=0 and G.encode() in missing.stderr and F.encode() in missing.stderr
        wrong=ad.replace(F.encode()+b'(u64,u64,u64,u64)',F.encode()+b'(u64,u64,u64,u32)')
        assert wrong!=ad and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        gs,xs,profiles=refs(td)
        rng=random.Random(0x128D1)
        corners=[0,1,2,3,(1<<32)-1,1<<32,(1<<32)+1,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
        corpus=[r for r in itertools.product(corners,repeat=4) if r[3]]
        corpus.extend((rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.randrange(1,U64+1)) for _ in range(25000))
        for _ in range(5000):
            a,b,c=(rng.getrandbits(64) for _ in range(3))
            hi=(a*b+c)>>64
            corpus.extend((a,b,c,d) for d in (hi-1,hi,hi+1,U64) if 1<=d<=U64)
        corpus.extend((rng.getrandbits(64),rng.getrandbits(64),0,rng.randrange(1,U64+1)) for _ in range(12000))
        corpus.extend([(U64,1,0,1),(U64,U64,U64,U64),(U64,U64,0,U64),(U64,1,1,2),(1<<63,2,0,3),(2,3,U64,5)])
        digest=hashlib.sha256();fit=overflow=direct=0
        for j,row in enumerate(corpus):
            a,b,c,d=row
            q=(a*b+c)//d
            good=q<=U64
            expected=min(q,U64)
            assert all(g(*row)==expected for g in gs),(row,q)
            if good:
                assert all(g(*row)==q for g in xs),(row,q)
                fit+=1
            else:overflow+=1
            for g,f,h,adapter in pairs:
                assert g(*row)==expected and f(*row)==good,(row,q)
                if not c:
                    assert h(a,b,d)==expected
                assert checked(adapter,0,*row,skew=j%8)==model(0,*row)
                assert checked(adapter,1,*row,skew=j%8)==model(1,*row)
            record(0,*row);record(1,*row)
            if not c:direct+=1
            digest.update(struct.pack('<6Q',*row,expected,int(not good)))
        refusals=0
        for _,_,_,adapter in pairs:
            for row in [(0,1,2,3,0),(1,U64,U64,0,0),(2,1,2,3,1),(U64,1,2,3,1)]:
                assert checked(adapter,*row)==(ERR,None);refusals+=1
                if adapter is pairs[0][3]:record(*row)
            for il in (0,1,8,24,39,40,41,48):
                for ol in (0,1,8,15,16,17,24,32):
                    if (il,ol)==(40,16):continue
                    assert checked(adapter,0,1,2,3,7,il,ol)==(ERR,None);refusals+=1
                    if adapter is pairs[0][3]:record(0,1,2,3,7,il,ol)
        mutations=[
            (b'carry:bool = compare.lt(added,low)',b'carry:bool = compare.lt(low,added)',(0,U64,1,1,2),(0,1,2,0,3)),
            (b'reduce:bool = bool.or(carry,large)',b'reduce:bool = bool.and(carry,large)',(0,1<<63,2,0,3),(0,1,2,0,3)),
            (b'fits:bool = compare.lt(high,d)',b'fits:bool = compare.le(high,d)',(1,U64,U64,U64,U64),(1,1,2,0,3)),
            (b'sentinel:u64 = const() {"value":18446744073709551615}',b'sentinel:u64 = const() {"value":18446744073709551614}',(0,U64,U64,0,1),(0,1,2,0,3)),
        ]
        for j,(before,after,bad,good) in enumerate(mutations):
            assert ps.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,ps.replace(before,after),m)
            _,_,_,fn=link(td/f'm{j}.so',m,x)
            assert checked(fn,*bad)!=model(*bad)
            assert checked(fn,*good)==model(*good)
        newmut=[(b'allowed:bool = bool.or(fits,generic)',b'allowed:bool = bool.and(fits,generic)',(1,1,2,3,7)),(b'branch qf write(qo,q,qz) write(qo,q,oneflag)',b'branch qf write(qo,q,oneflag) write(qo,q,qz)',(0,1,2,3,7))]
        for j,(before,after,witness) in enumerate(newmut):
            assert ad.count(before)==1
            mo=td/f'ad_mut{j}.o';make_obj(compiler,ad.replace(before,after),mo)
            _,_,_,v=link(td/f'ad_mut{j}.so',p,mo)
            assert checked(v,*witness)!=model(*witness)
        (args.build/'guard-rows.bin').write_bytes(guard_rows)
        rec={'status':'PASS','scope':'ordinary LP64 pure 128-bit unsigned mul/add/div numerical provider, generic sentinel and x86-defined quotient separated',
           'provider_source_sha256':sha(ps),'adapter_source_sha256':sha(ad),'compiler_sha256':PIN,'provider_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(x.read_bytes()),
           'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
           'generic_profiles':profiles,'original_x86_defined_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],
           'generic_value_rows':len(corpus),'x86_defined_rows':fit,'generic_overflow_sentinel_rows':overflow,
           'x86_mode_overflow_no_write_calls':overflow*3,'c_zero_direct_scalar_rows':direct,
           'original_generic_zero_ubsan_processes':2,'original_x86_invalid_arithmetic_fault_processes':2,
           'typed_external_relocations':{G:1,F:1},'missing_provider_link_refused':True,'typed_mismatch_compile_refused':True,
           'other_no_write_refusal_calls':refusals,'compiled_mutants_detected':len(mutations)+len(newmut),'guard_rows':len(guard_rows)//80,'guard_rows_sha256':sha(guard_rows),'old_provider_object_sha256':sha(po.read_bytes()),'old_adapter_object_sha256':sha(ao.read_bytes()),
           'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
