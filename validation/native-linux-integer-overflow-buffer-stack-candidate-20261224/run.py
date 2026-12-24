#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0 OR MIT
"""Original homogeneous 64-bit overflow macro stored-result and flag semantics, no allocation."""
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
PROVIDER=ROOT/'src/linux_integer_overflow_scalar_v1.hepta'
OLD=ROOT/'src/linux_integer_overflow_values_v1.hepta'
ADAPTER=Path(__file__).with_name('candidate.hepta')
LOCK=ROOT/'compatibility/native-linux-integer-overflow-v1-linux-source-lock.json'
U64=(1<<64)-1;MIN=-(1<<63);MAX=(1<<63)-1
HIGH='native_linux_wide_product_high_v1';LOW='native_linux_wide_product_low_v1'
NAMES=[f'native_linux_check_{op}_{kind}_flag_v1' for kind in ('u64','i64') for op in ('add','sub','mul','shl')]
RES='native_linux_check_shl_result_u64_v1'

def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']+[lock['hia_dependency']]:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    return lock

def macro(h,n):
    out=[]
    for l in h[h.index('#define '+n+'('):].splitlines():
        out.append(l)
        if not l.endswith('\\'):break
    return '\n'.join(out)+'\n'

def source_c():
    lock=verify_lock();h=(ROOT/lock['files'][0]['path']).read_text()
    check=re.search(r'static __always_inline bool __must_check __must_check_overflow\([^\n]*\)\n\{.*?\n\}',h,re.S).group(0)
    macros=''.join(macro(h,n) for n in ['check_add_overflow','check_sub_overflow','check_mul_overflow','check_shl_overflow','wrapping_add','wrapping_sub','wrapping_mul'])
    sizes='\n'.join(re.search(r'static __always_inline size_t __must_check '+n+r'\([^\n]*\)\n\{.*?\n\}',h,re.S).group(0) for n in ('size_add','size_sub','size_mul'))
    base='''#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef uint64_t u64;typedef int64_t i64;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define __must_check
#define unlikely(x) (x)
_Static_assert(sizeof(size_t)==8,"LP64");
'''
    wraps=[]
    for kind,t in [('u','u64'),('i','i64')]:
        for k,op in enumerate(('add','sub','mul','shl')):
            mode=k+(4 if kind=='i' else 0)
            second='i64' if op=='shl' else t
            wraps.append(f'bool f{mode}({t} a,{second} b,u64*out){{{t} r;bool result=check_{op}_overflow(a,b,&r);*out=(u64)r;return result;}}')
            if op!='shl':
                wraps.append(f'u64 w{mode}({t} a,{t} b){{return (u64)wrapping_{op}({t},a,b);}}')
    wraps.append('''bool f8(u64 a,u64 b,u64*out){size_t r;bool flag=check_add_overflow((size_t)a,(size_t)b,&r);*out=size_add(a,b);return flag;}
bool f9(u64 a,u64 b,u64*out){size_t r;bool flag=(a==SIZE_MAX || b==SIZE_MAX || check_sub_overflow((size_t)a,(size_t)b,&r));*out=size_sub(a,b);return flag;}
bool f10(u64 a,u64 b,u64*out){size_t r;bool flag=check_mul_overflow((size_t)a,(size_t)b,&r);*out=size_mul(a,b);return flag;}
''')
    return base+check+'\n'+macros+sizes+'\n'+'\n'.join(wraps)

def refs(td):
    c=td/'original.c';c.write_text(source_c());fs=[]
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(name+'.so');run(['gcc','-std=gnu11','-shared','-fPIC',*flags,c,'-o',p])
        lib=C.CDLL(str(p));f=[];w={}
        for k in range(11):
            fun=getattr(lib,f'f{k}')
            ta=C.c_int64 if 4<=k<=7 else C.c_uint64
            tb=C.c_int64 if 3<=k<=7 else C.c_uint64
            fun.argtypes=[ta,tb,C.POINTER(C.c_uint64)];fun.restype=C.c_bool;f.append(fun)
            if k in (0,1,2,4,5,6):
                wf=getattr(lib,f'w{k}');wf.argtypes=[ta,tb];wf.restype=C.c_uint64;w[k]=wf
        fs.append((f,w))
    return fs

def signed(v):return ((v+(1<<63))%(1<<64))-(1<<63)

def model(k,a,b):
    if k in (3,7):
        s=signed(b);valid=0<=s<64;sh=s if valid else 0
        result=(a<<sh)&U64
        if k==3:flag=not valid or result>>sh!=a
        else:flag=not valid or signed(a)<0 or signed(result)<0 or signed(result)>>sh!=signed(a)
        return result,int(flag)
    if 4<=k<=6:
        x,y=signed(a),signed(b)
        full=(x+y,x-y,x*y)[k-4]
        return full&U64,int(not MIN<=full<=MAX)
    if k<=2:
        full=(a+b,a-b,a*b)[k]
        return full&U64,int(not 0<=full<=U64)
    full=(a+b,a-b,a*b)[k-8]
    flag=not 0<=full<=U64 or (k==9 and (a==U64 or b==U64))
    return U64 if flag else full,int(flag)

def make_obj(compiler,raw,obj):
    obj.write_bytes(run([compiler],input=raw,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    lib=C.CDLL(str(path));fs=[]
    for k,n in enumerate(NAMES):
        f=getattr(lib,n);f.argtypes=[C.c_int64 if 4<=k<=7 else C.c_uint64,C.c_int64 if 3<=k<=7 else C.c_uint64];f.restype=C.c_bool;fs.append(f)
    r=getattr(lib,RES);r.argtypes=[C.c_uint64,C.c_int64];r.restype=C.c_uint64
    a=lib.native_linux_integer_overflow_values_v1
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return fs,r,a

def checked(f,k,a,b,il=24,ol=16,skew=0):
    raw=b'\x31'*16+struct.pack('<3Q',k,a,b)+b'\x72'*48
    i=C.create_string_buffer(raw);sent=b'\xa6'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,pos)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock=verify_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);ps=PROVIDER.read_bytes();ad=ADAPTER.read_bytes();dep=(ROOT/lock['hia_dependency']['path']).read_bytes()
        objs=[td/f'{n}.o' for n in ('product','provider','adapter')]
        cold=[td/f'{n}_cold.o' for n in ('product','provider','adapter')]
        for raw,obj,repeat in zip([dep,ps,ad],objs,cold):
            make_obj(compiler,raw,obj);make_obj(compiler,raw,repeat);assert obj.read_bytes()==repeat.read_bytes()
        assert sha(objs[0].read_bytes())==lock['hia_dependency']['object_sha256']
        assert set(run(['nm','-u',objs[1]]).decode().split()[1::2])=={HIGH,LOW}
        assert set(run(['nm','-u',objs[2]]).decode().split()[1::2])==set(NAMES[k] for k in (0,1,4,5))
        r1=run(['readelf','-Wr',objs[1]]).decode();r2=run(['readelf','-Wr',objs[2]]).decode()
        assert r1.count('R_X86_64_PLT32')==3 and r2.count('R_X86_64_PLT32')==5
        assert r1.count(HIGH)==2 and r1.count(LOW)==1
        for k,n in enumerate(NAMES):assert r2.count(n)==(2 if k==1 else 1 if k in (0,4,5) else 0)
        assert r2.count(RES)==0
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(s,*objs),link(s2,*cold),link(s3,*reversed(cold))]
        assert s.read_bytes()==s2.read_bytes()
        oldo=td/'old.o';make_obj(compiler,OLD.read_bytes(),oldo);pairs.append(link(td/'old.so',*objs[:-1],oldo))
        guard_rows=bytearray()
        def record(k,a,b,il=24,ol=16):
            status,v=(0,model(k,a,b)) if k<=10 and (il,ol)==(24,16) else (ERR,None)
            guard_rows.extend(struct.pack('<8Q',k,a,b,il,ol,status,*(v if v is not None else (0,0))))

        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(objs[1]),str(objs[2])],capture_output=True)
        assert missing.returncode!=0 and HIGH.encode() in missing.stderr and LOW.encode() in missing.stderr
        wrong=ps.replace(HIGH.encode()+b'(u64,u64,u64)',HIGH.encode()+b'(u64,u64,u32)')
        assert wrong!=ps and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        originals=refs(td)
        rng=random.Random(0x0F10)
        edges={0,1,2,3,U64,U64-1,1<<63,(1<<63)-1}
        for i in range(64):edges.update(v for v in ((1<<i)-1,1<<i,(1<<i)+1) if 0<=v<=U64)
        edges=sorted(edges);shift_edges=sorted(set((s&U64) for s in [*range(-3,68),MIN,MAX,-(1<<32),1<<32]))
        rows_by_mode=[0]*11;flags=[0]*11
        digest=hashlib.sha256()
        for k in range(11):
            rows=list(itertools.product(edges,shift_edges if k in (3,7) else edges))
            rows.extend((rng.getrandbits(64),rng.choice(shift_edges) if k in (3,7) and rng.randrange(2) else rng.getrandbits(64)) for _ in range(8000))
            for j,(a,b) in enumerate(rows):
                want=model(k,a,b)
                ca=signed(a) if 4<=k<=7 else a
                cb=signed(b) if 3<=k<=7 else b
                for fs,wrap in originals:
                    out=C.c_uint64(0)
                    flag=fs[k](ca,cb,C.byref(out))
                    assert (out.value,int(flag))==want,(k,a,b,want,out.value,flag)
                    if k in wrap:assert wrap[k](ca,cb)==want[0]
                for fs,shift,f in pairs:
                    if k<8:
                        assert fs[k](ca,cb)==bool(want[1])
                        if k in (3,7):assert shift(a,cb)==want[0]
                    assert checked(f,k,a,b,skew=j%8)==(0,want),(k,a,b,want)
                rows_by_mode[k]+=1;flags[k]+=want[1]
                record(k,a,b)
                digest.update(struct.pack('<5Q',k,a,b,*want))
        # Specific original result semantics even when flag true and size sentinel propagation.
        assert model(3,7,U64)==(7,1) and model(7,7,64)==(7,1)
        assert model(7,1<<63,0)==(1<<63,1)
        assert model(4,MAX,1)==(1<<63,1)
        assert model(9,U64,1)==(U64,1) and model(8,U64-1,1)==(U64,0)
        refusals=0
        for _,_,f in pairs:
            for k in (11,U64):
                assert checked(f,k,1,2)==(ERR,None);refusals+=1
                if f is pairs[0][2]:record(k,1,2)
            for il in (0,1,8,16,23,24,25,32):
                for ol in (0,1,8,15,16,17,24,32):
                    if(il,ol)==(24,16):continue
                    assert checked(f,0,1,2,il,ol)==(ERR,None);refusals+=1
                    if f is pairs[0][2]:record(0,1,2,il,ol)
        mutations=[
            (ps,b'overflow:bool = compare.lt(sum,a)',b'overflow:bool = compare.lt(a,sum)',1,(0,U64,1)),
            (ps,b'max_pos:u64 = const() {"value":9223372036854775807}',b'max_pos:u64 = const() {"value":9223372036854775808}',1,(6,1<<62,2)),
            (ps,b'nonnegative:bool = compare.le(zero,s)',b'nonnegative:bool = compare.lt(zero,s)',1,(3,7,0)),
            (ad,b'maxany:bool = bool.or(maxa,maxb)',b'maxany:bool = bool.and(maxa,maxb)',2,(9,U64,1)),
            (dep,b'block done(dh:u64)\n  ret(dh)',b'block done(dh:u64)\n  zero_bad:u64 = const() {"value":0}\n  ret(zero_bad)',0,(2,U64,2)),
        ]
        for j,(raw,before,after,which,row) in enumerate(mutations):
            assert raw.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,raw.replace(before,after),m)
            os=objs[:];os[which]=m
            flags_mut,_,f=link(td/f'm{j}.so',*os)
            k,a,b=row
            if which==2:assert checked(f,*row)!=(0,model(*row))
            else:assert flags_mut[k](signed(a) if 4<=k<=7 else a,signed(b) if 3<=k<=7 else b)!=bool(model(*row)[1])
        newmut=[(b'over:bool = compare.lt(q,da)',b'over:bool = compare.le(q,da)',(2,U64,1)),(b'over:bool = compare.lt(limit,ca)',b'over:bool = compare.le(limit,ca)',(3,U64,0)),(b'branch good shift(ha,hb) stored(ha)',b'branch good stored(ha) shift(ha,hb)',(3,7,2)),(b'branch saturated max() compute(k,a,b)',b'branch saturated compute(k,a,b) max()',(8,U64,2))]
        for j,(before,after,row) in enumerate(newmut):
            assert ad.count(before)==1
            m=td/f'ad_mut{j}.o';make_obj(compiler,ad.replace(before,after),m)
            _,_,f=link(td/f'ad_mut{j}.so',*objs[:-1],m);assert checked(f,*row)!=(0,model(*row))
        (args.build/'guard-rows.bin').write_bytes(guard_rows)
        rec={'status':'PASS','scope':'ordinary uniform u64/i64 integer overflow result plus flag and scalar size saturation numeric values only',
          'provider_source_sha256':sha(ps),'adapter_source_sha256':sha(ad),'compiler_sha256':PIN,'product_object_sha256':sha(objs[0].read_bytes()),
          'provider_object_sha256':sha(objs[1].read_bytes()),'adapter_object_sha256':sha(objs[2].read_bytes()),
          'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
          'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'valid_rows_by_mode':rows_by_mode,'valid_rows':sum(rows_by_mode),
          'overflow_or_bad_shift_or_size_saturation_rows_by_mode':flags,'original_wrapping_value_checks':sum(rows_by_mode[k] for k in (0,1,2,4,5,6)),
          'explicit_original_witnesses':{'invalid_shift_stores_input_and_flags':[7,1],'signed_MAX_add_1':[1<<63,1],'size_sub_MAX_1':[U64,1],'size_add_MAX_minus1_1':[U64,0]},
          'typed_external_relocations':{HIGH:2,LOW:1,**{NAMES[k]:2 if k==1 else 1 for k in (0,1,4,5)}},
          'typed_mismatch_compile_refused':True,'missing_product_link_refused':True,'no_write_refusal_calls':refusals,
          'compiled_mutants_detected':len(mutations)+len(newmut),'original_provider_mutants_compared_at_scalar_entry':4,'guard_rows':len(guard_rows)//64,'guard_rows_sha256':sha(guard_rows),'old_adapter_object_sha256':sha(oldo.read_bytes()),'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
