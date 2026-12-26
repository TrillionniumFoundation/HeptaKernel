#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original Linux continued-fraction approximation vs HIA and independent oracles."""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct
import tempfile
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tests"))
from test_linux_int_pow_v1_native import sha, run, PIN, ERR

ROOT=Path(__file__).resolve().parents[2]
OLD=ROOT/'src/linux_rational_best_approximation_v1.hepta'
SRC=Path(__file__).with_name('candidate.hepta')
REF=ROOT/'tests/linux_reference/rational_locked'
LOCK=ROOT/'compatibility/native-linux-rational-best-approximation-v1-linux-source-lock.json'
MASK=(1<<64)-1

def verify_lock():
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']:
        b=(REF/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']

def model(n,d,maxn,maxd):
    # Evaluate convergent tuples and explicit machine-width midpoint predicate.
    older=(0,1)
    newer=(1,0)
    while d:
        quotient,remainder=divmod(n,d)
        curr=tuple((p+quotient*q)&MASK for p,q in zip(older,newer))
        if curr[0]>maxn or curr[1]>maxd:
            cap=[((bound-prev)&MASK)//step for bound,prev,step in zip((maxn,maxd),older,newer) if step]
            t=min(cap,default=MASK)
            double=(t+t)&MASK
            if newer[1]==0 or double>quotient or (double==quotient and (older[1]*d&MASK)>(newer[1]*remainder&MASK)):
                return tuple((p+t*q)&MASK for p,q in zip(older,newer))
            break
        older,newer=newer,curr
        n,d=d,remainder
    return newer

def actual_math_optimum(row,result):
    """Independent bounded rational optimization, no continued fractions or tie-order assumption."""
    n,d,maxn,maxd=row
    p,q=result
    assert q>0 and q<=maxd and p<=maxn
    # For every possible denominator, only floor and ceil nearest numerator can optimize;
    # compare absolute errors by cross multiplication, no floating point.
    error=abs(p*d-n*q)
    for den in range(1,maxd+1):
        num=n*den//d
        for candidate in (min(maxn,num),min(maxn,num+1)):
            assert error*den<=abs(candidate*d-n*den)*q,(row,result,candidate,den)

def native(compiler,raw,p):
    obj=p.with_suffix('.o')
    obj.write_bytes(run([compiler],input=raw,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',p,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',p]).decode()
    f=C.CDLL(str(p)).native_linux_rational_best_approximation_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,sha(obj.read_bytes()),sha(p.read_bytes())

def refs(td):
    inc=td/'linux';inc.mkdir()
    (inc/'rational.h').write_bytes((REF/'include/linux/rational.h').read_bytes())
    (inc/'compiler.h').write_text('/* no used macros */\n')
    (inc/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    (inc/'minmax.h').write_text('#define min(x,y) ((x)<(y)?(x):(y))\n')
    (inc/'limits.h').write_text('#include <limits.h>\n_Static_assert(sizeof(unsigned long)==8,"LP64");\n')
    (inc/'module.h').write_text('#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n')
    fs=[]
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(name+'.so')
        run(['gcc','-std=gnu11','-fPIC','-shared',*flags,'-I',td,REF/'lib/math/rational.c','-o',p])
        f=C.CDLL(str(p)).rational_best_approximation
        f.argtypes=[C.c_ulong]*4+[C.POINTER(C.c_ulong)]*2;f.restype=None
        fs.append(f)
    return fs

def original(f,row):
    n=C.c_ulong(0x33);d=C.c_ulong(0x44)
    f(*row,C.byref(n),C.byref(d))
    return n.value,d.value

def call(f,row,il=32,ol=16,skew=0):
    a=b'\x16'*16+struct.pack('<4Q',*row)+b'\xa1'*32
    i=C.create_string_buffer(a)
    sentinel=b'\x39'*64
    o=C.create_string_buffer(sentinel)
    offset=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+offset,ol)
    assert i.raw==a+b'\0'
    if status!=0:
        assert o.raw==sentinel+b'\0'
        return status,None
    assert o.raw[:offset]==sentinel[:offset] and o.raw[offset+16:]==sentinel[offset+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,offset)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    a=ap.parse_args();compiler=a.compiler.resolve()
    assert sha(compiler.read_bytes())==PIN
    verify_lock();a.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as temp:
        td=Path(temp);source=SRC.read_bytes()
        f,obj,so=native(compiler,source,td/'rational.so')
        g,obj2,so2=native(compiler,source,td/'cold.so')
        assert (obj,so)==(obj2,so2)
        old,old_obj,old_so=native(compiler,OLD.read_bytes(),td/'old.so')
        guard_rows=bytearray()
        def record(row,want,il=32,ol=16):
            status=0 if want is not None else ERR
            guard_rows.extend(struct.pack('<9Q',*row,il,ol,status,*(want if want is not None else (0,0))))

        cf=refs(td)
        small=list(itertools.product(range(17),range(1,17),range(11),range(1,11)))
        corners=(0,1,2,3,7,31,255,65535,1<<32,(1<<63)-1,1<<63,(1<<63)+1,MASK-1,MASK)
        boundary=list(itertools.product(corners,repeat=4))
        rng=random.Random(0xA7710)
        full=[tuple(rng.getrandbits(64) for _ in range(4)) for _ in range(30000)]
        # Include low caps and full-width inputs to hit stopped convergents.
        narrow=[(rng.getrandbits(64),rng.getrandbits(64),rng.randrange(1<<16),rng.randrange(1<<16)) for _ in range(5000)]
        # Euclidean slow-path Fibonacci sequence, plus known overflow of 2*t.
        fib=[1,1]
        while fib[-1]+fib[-2]<=MASK:fib.append(fib[-1]+fib[-2])
        long=[(n,d,mn,md) for n,d in zip(fib[1:],fib) for mn,md in ((1,1),(MASK,MASK),(1<<32,1<<32),(n//2,d//2),(n,d))]
        wrap=(1,MASK,1,1<<63)
        special=[wrap,(1,0,0,0),(0,0,MASK,MASK),(3,2,2,1),(31415,10000,255,31),(7,6,3,3)]
        corpus=small+boundary+full+narrow+long+special
        digest=hashlib.sha256()
        math_pass=0
        zero_cap_exceeds=0
        for i,row in enumerate(corpus):
            want=model(*row)
            assert all(original(c,row)==want for c in cf),row
            assert call(f,row,skew=i%8)==call(g,row,skew=i%8)==call(old,row,skew=i%8)==(0,want),row
            record(row,want)
            if i<len(small):
                if row[2]==0 and want[0]!=0:
                    assert want[1]>0
                    zero_cap_exceeds+=1
                else:
                    actual_math_optimum(row,want)
                    math_pass+=1
            digest.update(struct.pack('<6Q',*row,*want))
        # Full LP64 C's double wraps to zero, retaining 0/1. The admissible competitor 1/2^63
        # is strictly closer to 1/(2^64-1), proving the C result isn't a mathematical optimum here.
        assert model(*wrap)==(0,1)
        assert zero_cap_exceeds==1066
        assert model(1,2,0,2)==(1,2)
        for c in cf:assert original(c,(1,2,0,2))==(1,2)
        assert abs(MASK-(1<<63)) < (1<<63)
        for c in cf:assert original(c,wrap)==(0,1)
        refusals=0
        for fun in (f,g,old):
            for il in (0,1,8,16,24,31,32,33,64):
                for ol in (0,1,8,15,16,17,32):
                    if (il,ol)==(32,16):continue
                    assert call(fun,(31415,10000,255,31),il,ol)==(ERR,None)
                    refusals+=1
                    if fun is f:record((31415,10000,255,31),None,il,ol)
        mutations=[
            (b'compare.lt(right,left)',b'compare.le(right,left)'),
            (b'int.mul.wrap(mt,two)',b'int.add.wrap(mt,two)'),
            (b'int.add.wrap(sn0,snprod)',b'int.sub.wrap(sn0,snprod)'),
            (b'compare.lt(nq,ct)',b'compare.lt(ct,nq)'),
            (b'bool.and(equal,semi_closer)',b'bool.or(equal,semi_closer)'),
        ]
        witnesses=[]
        for j,(before,after) in enumerate(mutations):
            assert source.count(before)==1
            bad,*_=native(compiler,source.replace(before,after),td/f'm{j}.so')
            witness=next((row for row in small if call(bad,row)!=(0,model(*row))),None)
            assert witness is not None,j
            assert call(bad,(1,0,1,1))==(0,(1,0))
            witnesses.append(list(witness))
        (a.build/'guard-rows.bin').write_bytes(guard_rows)
        receipt={'guard_rows':len(guard_rows)//72,'guard_rows_sha256':sha(guard_rows),'old_object_sha256':old_obj,'status':'PASS','scope':'ordinary LP64 Linux rational_best_approximation exact unsigned value candidate',
            'source_sha256':sha(source),'compiler_sha256':PIN,'object_sha256':obj,'shared_object_sha256':so,
            'valid_comparison_rows':len(corpus),'independent_mathematical_optimum_rows':math_pass,'small_zero_numerator_cap_exceeding_rows':zero_cap_exceeds,'zero_cap_original_witness':{'input':[1,2,0,2],'original':[1,2]},
            'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'cold_objects_identical':True,
            'no_write_refusal_calls':refusals,'compiled_mutants_detected':len(witnesses),'mutant_witness_rows':witnesses,
            'full_width_mathematical_mismatch_witness':{'input':list(wrap),'original':[0,1],'closer_competitor':[1,1<<63]},
            'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(receipt,sort_keys=True))

if __name__=='__main__':main()
