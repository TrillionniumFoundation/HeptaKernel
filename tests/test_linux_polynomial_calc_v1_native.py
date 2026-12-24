#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original Linux signed factor-redistributed polynomial and bounded native HIA."""
import argparse
import ctypes as C
from fractions import Fraction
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
SRC=ROOT/'src/linux_polynomial_calc_v1.hepta'
REF=ROOT/'tests/linux_reference/polynomial_locked'
LOCK=ROOT/'compatibility/native-linux-polynomial-calc-v1-linux-source-lock.json'
MIN=-(1<<63);MAX=(1<<63)-1;ERANGE=(1<<64)-34

def verify_lock():
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']:
        b=(REF/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']

class Undefined(Exception):pass

def signed(v):
    if not MIN<=v<=MAX:raise Undefined
    return v

def divide(a,b):
    if b==0:raise Undefined
    r=abs(a)//abs(b)
    return signed(-r if (a<0)!=(b<0) else r)

def model(data,total,terms):
    if not 1<=len(terms)<=64 or any(not 0<=r[0]<=64 for r in terms) or any(r[0]==0 for r in terms[:-1]) or terms[-1][0]!=0:
        return ERR,None
    try:
        accumulated=0
        for degree,c,distributed,leftover in terms:
            for _ in range(degree):
                # C macro mult_frac evaluates quotient and residue products separately.
                q=divide(c,distributed)
                r=c-q*distributed
                c=signed(signed(q*data)+divide(signed(r*data),distributed))
            accumulated=signed(accumulated+divide(c,leftover))
        return 0,divide(accumulated,total or 1)
    except Undefined:return ERANGE,None

def exact_ideal(data,total,terms):
    return int(sum(Fraction(c,leftover)*Fraction(data,distributed)**degree if degree else Fraction(c,leftover)
                   for degree,c,distributed,leftover in terms)/(total or 1))

def native(compiler,source,path):
    obj=path.with_suffix('.o')
    obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    f=C.CDLL(str(path)).native_linux_polynomial_calc_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,sha(obj.read_bytes()),sha(path.read_bytes())

def payload(row):
    data,total,terms=row
    return struct.pack('<2q',data,total)+b''.join(struct.pack('<Q3q',*r) for r in terms)

def call(f,row,il=None,ol=8,skew=0):
    p=payload(row)
    raw=b'\x5d'*16+p+b'\x6a'*64
    i=C.create_string_buffer(raw)
    sent=b'\x7b'*64;o=C.create_string_buffer(sent)
    pos=8+skew
    status=f(C.addressof(i)+16,len(p) if il is None else il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0'
        return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+8:]==sent[pos+8:]+b'\0'
    return status,struct.unpack_from('<q',o.raw,pos)[0]

def c_refs(td):
    inc=td/'linux';inc.mkdir()
    (inc/'polynomial.h').write_bytes((REF/'include/linux/polynomial.h').read_bytes())
    (inc/'export.h').write_text('#define EXPORT_SYMBOL_GPL(x)\n')
    (inc/'module.h').write_text('#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n')
    # The actual original macro body is copied unchanged from the locked header.
    full=(REF/'include/linux/math.h').read_text()
    macro=full[full.index('#define mult_frac('):]
    macro=macro[:macro.index('\n})')+3]
    assert macro.endswith('})')
    (inc/'math.h').write_text(macro+'\n_Static_assert(sizeof(long)==8,"LP64");\n')
    fs=[]
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(name+'.so')
        run(['gcc','-std=gnu11','-fPIC','-shared',*flags,'-I',td,REF/'lib/math/polynomial.c','-o',p])
        f=C.CDLL(str(p)).polynomial_calc
        f.argtypes=[C.c_void_p,C.c_long];f.restype=C.c_long
        fs.append(f)
    return fs

def original(f,row):
    p=payload(row);buf=C.create_string_buffer(p)
    assert C.sizeof(C.c_long)==8
    return f(C.addressof(buf)+8,row[0])

ZERO=(0,0,1,1)
INVALID=[
    (1,1,[(1,1,0,1),ZERO]),  # division by zero in mult_frac
    (1,1,[(1,MIN,-1,1),ZERO]), # signed division overflow
    (2,1,[(1,MAX,1,1),ZERO]), # quotient product overflow
    (2,1,[(1,MAX-1,MAX,1),ZERO]), # remainder product overflow
    (MAX,1,[(1,3,2,1),ZERO]), # sum within mult_frac overflow
    (0,1,[(0,1,0,0)]), # leftover divide by zero
    (0,1,[(0,MIN,0,-1)]), # leftover divide overflow
    (1,1,[(1,MAX,1,1),(0,1,1,1)]), # accumulator overflow positive
    (1,1,[(1,MIN,1,1),(0,-1,1,1)]), # accumulator overflow negative
    (0,-1,[(0,MIN,1,1)]), # final division overflow
]

def original_undefined_controls(td):
    # UBSan executes each real original C failure in a separate process, never
    # feeding undefined cases to the positive reference profile.
    harness=td/'undefined.c'
    def literal(v):
        if v==MIN:return '(-9223372036854775807L-1)'
        return str(v)+'L'
    c=['#include <linux/polynomial.h>','#include <stdlib.h>','int main(int argc,char **argv){if(argc!=2)return 2;switch(atoi(argv[1])){']
    for i,(data,total,terms) in enumerate(INVALID):
        body=','.join('{'+','.join(literal(v) for v in r)+'}' for r in terms)
        c.append(f'case {i}: {{ struct {{long total;struct polynomial_term terms[{len(terms)}];}} p={{{literal(total)},{{{body}}}}};volatile long x=polynomial_calc((const struct polynomial*)&p,{literal(data)});(void)x;return 0;}}')
    c.append('default:return 3;}}')
    harness.write_text('\n'.join(c)+'\n')
    exe=td/'undefined'
    run(['gcc','-std=gnu11','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined','-I',td,REF/'lib/math/polynomial.c',harness,'-o',exe])
    for i in range(len(INVALID)):
        r=S.run([str(exe),str(i)],capture_output=True)
        assert r.returncode!=0 and b'runtime error' in r.stderr,(i,r.stderr)
    return len(INVALID)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    a=ap.parse_args();compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    verify_lock();a.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as name:
        td=Path(name);source=SRC.read_bytes()
        f,obj,so=native(compiler,source,td/'poly.so')
        g,obj2,so2=native(compiler,source,td/'cold.so')
        assert (obj,so)==(obj2,so2)
        originals=c_refs(td)
        rng=random.Random(0x9011)
        rows=[]
        for data,coef,degree,dd,ld in itertools.product(range(-8,9),range(-7,8),range(4),[v for v in range(-5,6) if v],[v for v in range(-4,5) if v]):
            terms=[(degree,coef,dd,ld)]+([(0,2,0,1)] if degree else [])
            rows.append((data,0 if (data+coef)%5==0 else 3,terms))
        for _ in range(10000):
            terms=[(rng.randrange(1,9),rng.randrange(-1000,1001),rng.choice([-17,-3,-1,1,2,19]),rng.choice([-13,-2,1,5])) for _ in range(rng.randrange(1,9))]
            terms.append((0,rng.randrange(-10000,10001),0,rng.choice([-13,-2,1,5])))
            rows.append((rng.randrange(-20,21),rng.choice([-100,-2,0,1,3,100]),terms))
        edges=[MIN,MIN+1,-(1<<32),-3,-2,-1,0,1,2,3,1<<32,MAX-1,MAX]
        for _ in range(12000):
            d=rng.choice(edges) if rng.randrange(2) else rng.randrange(MIN,MAX+1)
            t=rng.choice(edges)
            degree=rng.randrange(4)
            term=(degree,rng.choice(edges),rng.choice(edges),rng.choice(edges))
            rows.append((d,t,[term]+([ZERO] if degree else [])))
        exact_different=(3,1,[(2,1,2,1),ZERO])
        assert model(*exact_different)==(0,1) and exact_ideal(*exact_different)==2
        rows+=INVALID+[exact_different,(0,0,[(0,MIN,0,1)]),(1,0,[(64,1,1,1)]*63+[ZERO]),(1,-1,[(64,1,1,1),ZERO])]
        digest=hashlib.sha256();good=bad=malformed=0
        for i,row in enumerate(rows):
            want=model(*row)
            got=call(f,row,skew=i%8);got2=call(g,row,skew=i%8)
            assert got==got2==want,(row,want,got,got2)
            if want[0]==0:
                assert all(original(c,row)==want[1] for c in originals),row
                good+=1
            else:
                assert want==(ERANGE,None)
                bad+=1
            digest.update(payload(row)+struct.pack('<Qq',want[0],want[1] or 0))
        for row in INVALID:assert model(*row)==(ERANGE,None)
        ub=original_undefined_controls(td)
        malformed_rows=[
            (1,1,[]),(1,1,[(65,1,1,1),ZERO]),(1,1,[(1,1,1,1)]),
            (1,1,[ZERO,ZERO]),(1,1,[(1,1,1,1)]*64+[ZERO]),
            (1,1,[(1<<32,1,1,1),ZERO])
        ]
        for fn in (f,g):
            for row in malformed_rows:
                assert call(fn,row)==(ERR,None);malformed+=1
            fixed=(5,1,[(1,1,1,1),ZERO])
            for il in (0,15,16,31,47,48,49,63,79,80,81,96,112):
                for ol in (0,1,7,8,9,16):
                    # 48 and 112 are shape-valid length but deliberately missing the final zero,
                    # or expose extra sentinel bytes; still must fail before arithmetic.
                    if (il,ol)==(80,8):continue
                    assert call(fn,fixed,il,ol)==(ERR,None),(il,ol)
                    malformed+=1
        mutations=[
            (b'frac:i64 = int.div.checked(rprod,d)',b'frac:i64 = int.div.checked(qprod,d)',exact_different),
            (b'ione:i64 = const() {"value":1}',b'ione:i64 = const() {"value":2}',(3,0,[(0,9,0,1)])),
            (b'limit:u64 = const() {"value":64}',b'limit:u64 = const() {"value":65}',(1,1,[(65,1,1,1),ZERO])),
            (b'pvalid:bool = compare.le(pa,ps)',b'pvalid:bool = compare.le(ps,pa)',(1,1,[(0,1,1,1)])),
        ]
        for j,(before,after,witness) in enumerate(mutations):
            assert source.count(before)==1
            muted,*_=native(compiler,source.replace(before,after),td/f'mutant{j}.so')
            # shape mutant may return success where original adapter refused; other mutants stay bounded.
            expected=model(*witness)
            observed=call(muted,witness)
            assert observed!=expected,(j,expected,observed)
        receipt={'status':'PASS','scope':'ordinary x86-64 LP64 signed polynomial C-defined values with bounded transport and no-write undefined arithmetic refusals',
            'source_sha256':sha(source),'compiler_sha256':PIN,'object_sha256':obj,'shared_object_sha256':so,
            'cold_objects_identical':True,'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],
            'valid_c_defined_rows':good,'undefined_arithmetic_rows':bad,'undefined_arithmetic_no_write_calls':bad*2,
            'original_ubsan_undefined_process_controls':ub,'malformed_no_write_calls':malformed,
            'compiled_mutants_detected':len(mutations),'original_rounding_counterexample':{'data':3,'total':1,'terms':exact_different[2],'original':1,'ideal_exact_rational_trunc':2},
            'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))

if __name__=='__main__':main()
