#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact iterative div helper and separately optimized ordinary numeric projection."""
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
SRC=ROOT/'src/linux_iter_div_u64_values_v1.hepta'
DEP=ROOT/'src/linux_div_u64_scalar_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-iter-div-u64-v1-linux-source-lock.json'
P='native_linux_div_u64_scalar_v1';R='native_linux_div_u64_remainder_scalar_v1'
U32=(1<<32)-1;U64=(1<<64)-1

def source_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']+[lock['hia_dependency']]:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    return lock

def refs(td):
    lock=source_lock()
    div=(ROOT/lock['files'][0]['path']).read_text()
    wrapper=re.search(r'u32 iter_div_u64_rem\([^\n]*\)\n\{.*?\n\}',div,re.S).group(0)
    raw=(ROOT/lock['files'][1]['path']).read_text()
    orig=re.search(r'static __always_inline u32\n__iter_div_u64_rem\([^\n]*\)\n\{.*?\n\}',raw,re.S).group(0)
    c=td/'original.c'
    c.write_text('#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\n'+orig+'\n'+wrapper+'\n')
    fs=[]
    for n,fl in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(n+'.so');run(['gcc','-std=gnu11','-fPIC','-shared',*fl,c,'-o',p])
        f=C.CDLL(str(p)).iter_div_u64_rem;f.argtypes=[C.c_uint64,C.c_uint32,C.POINTER(C.c_uint64)];f.restype=C.c_uint32;fs.append(f)
    return fs

def make_obj(compiler,src,obj):
    obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    f=C.CDLL(str(path)).native_linux_iter_div_u64_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f

def checked(f,k,n,d,il=24,ol=16,skew=0):
    raw=b'\x53'*16+struct.pack('<3Q',k,n,d)+b'\x19'*32
    i=C.create_string_buffer(raw);sent=b'\xec'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,pos)

def model(n,d):
    q,r=divmod(n,d)
    return q&U32,r

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock=source_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);source=SRC.read_bytes();dep=DEP.read_bytes()
        p,p2,x,x2=[td/f'{n}.o' for n in ('provider','provider_cold','adapter','adapter_cold')]
        for raw,obj in [(dep,p),(dep,p2),(source,x),(source,x2)]:make_obj(compiler,raw,obj)
        assert p.read_bytes()==p2.read_bytes() and x.read_bytes()==x2.read_bytes()
        assert sha(p.read_bytes())==lock['hia_dependency']['object_sha256']
        assert not run(['nm','-u',p]).strip()
        assert set(run(['nm','-u',x]).decode().split()[1::2])=={P,R}
        rel=run(['readelf','-Wr',x]).decode()
        assert rel.count('R_X86_64_PLT32')==2 and rel.count(P)==rel.count(R)==1
        s,s2,s3=[td/f'{n}.so' for n in ('original','cold','reverse')]
        pairs=[link(s,p,x),link(s2,p2,x2),link(s3,x2,p2)]
        assert s.read_bytes()==s2.read_bytes()
        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(x)],capture_output=True)
        assert missing.returncode!=0 and P.encode() in missing.stderr and R.encode() in missing.stderr
        wrong=source.replace(P.encode()+b'(u64,u32)',P.encode()+b'(u64,u64)')
        assert wrong!=source and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        originals=refs(td)
        ds={1,2,3,5,7,U32,U32-1}
        for k in range(32):ds.update(x for x in ((1<<k)-1,1<<k,(1<<k)+1) if 1<=x<=U32)
        rows=[(q*d+r,d) for q,d in itertools.product((0,1,2,3,7,15,16,31,32,255,256,1023,1024,4096),sorted(ds)) for r in {0,d//2,d-1}]
        rng=random.Random(0x17E2)
        for _ in range(2000):
            d=rng.randrange(1,U32+1);q=rng.randrange(0,2048)
            rows.append((q*d+rng.randrange(d),d))
        # Original repeated subtraction intentionally resists optimization; compare all
        # original/exact-loop profiles only on measurable bounded quotient inputs.
        digest=hashlib.sha256()
        for j,(n,d) in enumerate(rows):
            q,r=model(n,d)
            for c in originals:
                out=C.c_uint64(0x77);assert c(n,d,C.byref(out))==q and out.value==r
            for f in pairs:
                assert checked(f,0,n,d,skew=j%8)==checked(f,1,n,d,skew=j%8)==(0,(q,r))
            digest.update(struct.pack('<QIII',n,d,q,r))
        # Large quotient correctness is mathematical/optimized-only, not a claim that billions
        # of original loop iterations have run. The original loop invariant establishes wrap.
        full=[(U64,1),(U64,2),(1<<32,1),((1<<32)+1,1),(U64,U32),(U64,U32-1)]
        full.extend((rng.getrandbits(64),rng.randrange(1,U32+1)) for _ in range(30000))
        wraps=0
        for j,(n,d) in enumerate(full):
            expected=model(n,d)
            if n//d>U32:wraps+=1
            for f in pairs:assert checked(f,1,n,d,skew=j%8)==(0,expected)
            digest.update(struct.pack('<QIII',n,d,*expected))
        refusals=0
        for f in pairs:
            for row in [(0,17,0),(1,17,0),(0,17,1<<32),(1,17,1<<32),(2,17,3)]:
                assert checked(f,*row)==(ERR,None);refusals+=1
            for il in (0,1,8,16,23,24,25,32):
                for ol in (0,1,8,15,16,17,24,32):
                    if(il,ol)==(24,16):continue
                    assert checked(f,0,17,3,il,ol)==(ERR,None);refusals+=1
        mutations=[
            (b'oneq:u32 = const() {"value":1}',b'oneq:u32 = const() {"value":2}',(0,7,7)),
            (b'more:bool = compare.le(ld,lr)',b'more:bool = compare.lt(ld,lr)',(0,7,7)),
            (b'q32:u32 = int.cast(fullq)',b'q32:u32 = int.cast(ed)',(1,19,3))
        ]
        for j,(before,after,witness) in enumerate(mutations):
            assert source.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,source.replace(before,after),m)
            f=link(td/f'm{j}.so',m,p)
            assert checked(f,*witness)!=(0,model(*witness[1:]))
        rec={'status':'PASS','scope':'ordinary original iterative div/rem and separate optimized numeric projection',
          'source_sha256':sha(source),'compiler_sha256':PIN,'dependency_source_sha256':sha(dep),
          'dependency_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(x.read_bytes()),
          'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
          'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'original_and_both_hia_rows':len(rows),
          'optimized_only_full_width_rows':len(full),'optimized_only_quotient_wrap_rows':wraps,
          'original_zero_divisor':'nonprogress loop; excluded without attempting to run it',
          'typed_external_relocations':{P:'R_X86_64_PLT32',R:'R_X86_64_PLT32'},
          'typed_mismatch_compile_refused':True,'missing_provider_link_refused':True,
          'no_write_refusal_calls':refusals,'compiled_mutants_detected':len(mutations),
          'transcript_sha256':digest.hexdigest(),'original_large_quotient_runtime_qualified':False,'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
