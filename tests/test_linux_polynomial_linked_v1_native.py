#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Canonical typed mult_frac/signed-div direct reuse in original polynomial numeric caller."""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct
import subprocess as S
import sys
import tempfile
import test_linux_polynomial_calc_v1_native as old
from test_linux_int_pow_v1_native import sha,run,PIN,ERR

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_polynomial_calc_linked_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-polynomial-linked-v1-closure-lock.json'
D='native_linux_div64_s64_scalar_v1';F='native_linux_mult_frac_i64_strict_ok_v1';M='native_linux_mult_frac_i64_wrap_scalar_v1'

def verify_lock():
    lock=json.loads(LOCK.read_text())
    for item in [lock['prior_candidate'],*lock['dependencies']]:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    assert run([sys.executable,ROOT/'tools/author_linux_polynomial_linked_v1.py'])==SRC.read_bytes()
    old.verify_lock()
    return lock

def corpus():
    rng=random.Random(0x9011);rows=[]
    for data,coef,degree,dd,ld in itertools.product(range(-8,9),range(-7,8),range(4),[v for v in range(-5,6) if v],[v for v in range(-4,5) if v]):
        terms=[(degree,coef,dd,ld)]+([(0,2,0,1)] if degree else [])
        rows.append((data,0 if (data+coef)%5==0 else 3,terms))
    for _ in range(10000):
        terms=[(rng.randrange(1,9),rng.randrange(-1000,1001),rng.choice([-17,-3,-1,1,2,19]),rng.choice([-13,-2,1,5])) for _ in range(rng.randrange(1,9))]
        terms.append((0,rng.randrange(-10000,10001),0,rng.choice([-13,-2,1,5])))
        rows.append((rng.randrange(-20,21),rng.choice([-100,-2,0,1,3,100]),terms))
    edges=[old.MIN,old.MIN+1,-(1<<32),-3,-2,-1,0,1,2,3,1<<32,old.MAX-1,old.MAX]
    for _ in range(12000):
        d=rng.choice(edges) if rng.randrange(2) else rng.randrange(old.MIN,old.MAX+1)
        t=rng.choice(edges)
        degree=rng.randrange(4)
        term=(degree,rng.choice(edges),rng.choice(edges),rng.choice(edges))
        rows.append((d,t,[term]+([old.ZERO] if degree else [])))
    exact_different=(3,1,[(2,1,2,1),old.ZERO])
    rows+=old.INVALID+[exact_different,(0,0,[(0,old.MIN,0,1)]),(1,0,[(64,1,1,1)]*63+[old.ZERO]),(1,-1,[(64,1,1,1),old.ZERO])]
    return rows

def object_file(compiler,source,path):
    path.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',path]).decode()

def linked(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    f=C.CDLL(str(path)).native_linux_polynomial_calc_linked_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock=verify_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);source=SRC.read_bytes();deps=[(ROOT/i['path']).read_bytes() for i in lock['dependencies']]
        objs=[td/f'{n}.o' for n in ('div','frac','caller')]
        cold=[td/f'{n}_cold.o' for n in ('div','frac','caller')]
        for raw,obj,repeat in zip([*deps,source],objs,cold):
            object_file(compiler,raw,obj);object_file(compiler,raw,repeat);assert obj.read_bytes()==repeat.read_bytes()
        for obj,item in zip(objs,lock['dependencies']):assert sha(obj.read_bytes())==item['object_sha256']
        assert set(run(['nm','-u',objs[-1]]).decode().split()[1::2])=={D,F,M}
        rel=run(['readelf','-Wr',objs[-1]]).decode()
        assert rel.count('R_X86_64_PLT32')==4 and rel.count(D)==2 and rel.count(F)==rel.count(M)==1
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        fs=[linked(s,*objs),linked(s2,*cold),linked(s3,*reversed(cold))]
        assert s.read_bytes()==s2.read_bytes()
        prior=(ROOT/lock['prior_candidate']['path']).read_bytes()
        previous,prev_obj,prev_so=old.native(compiler,prior,td/'previous.so')
        assert prev_obj==lock['prior_candidate']['object_sha256']
        refs=old.c_refs(td)
        digest=hashlib.sha256();good=bad=0
        for j,row in enumerate(corpus()):
            want=old.model(*row)
            assert old.call(previous,row,skew=j%8)==want
            for f in fs:assert old.call(f,row,skew=j%8)==want
            if want[0]==0:
                assert all(old.original(c,row)==want[1] for c in refs),row
                good+=1
            else:
                assert want==(old.ERANGE,None);bad+=1
            digest.update(old.payload(row)+struct.pack('<Qq',want[0],want[1] or 0))
        historical=json.loads((ROOT/'validation/native-linux-polynomial-calc-v1-20261224/receipt.json').read_text())
        assert digest.hexdigest()==historical['transcript_sha256']
        assert good==historical['valid_c_defined_rows'] and bad==historical['undefined_arithmetic_rows']
        ub=old.original_undefined_controls(td)
        malformed_rows=[(1,1,[]),(1,1,[(65,1,1,1),old.ZERO]),(1,1,[(1,1,1,1)]),(1,1,[old.ZERO,old.ZERO]),(1,1,[(1,1,1,1)]*64+[old.ZERO]),(1,1,[(1<<32,1,1,1),old.ZERO])]
        malformed=0
        for f in [previous,*fs]:
            for row in malformed_rows:
                assert old.call(f,row)==(ERR,None);malformed+=1
            fixed=(5,1,[(1,1,1,1),old.ZERO])
            for il in (0,15,16,31,47,48,49,63,79,80,81,96,112):
                for ol in (0,1,7,8,9,16):
                    if (il,ol)==(80,8):continue
                    assert old.call(f,fixed,il,ol)==(ERR,None);malformed+=1
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing_frac.so'),str(objs[0]),str(objs[2])],capture_output=True)
        assert miss.returncode!=0 and F.encode() in miss.stderr and M.encode() in miss.stderr
        miss2=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing_div.so'),str(objs[1]),str(objs[2])],capture_output=True)
        assert miss2.returncode!=0 and D.encode() in miss2.stderr
        wrong=source.replace(F.encode()+b'(i64,i64,i64)',F.encode()+b'(i64,i64,u64)')
        assert wrong!=source and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        mutations=[
            (deps[1],b'sum:i64 = int.add.wrap(qprod,part)',b'sum:i64 = int.sub.wrap(qprod,part)',1,(3,1,[(1,1,2,1),old.ZERO])),
            (deps[1],b'pvalid:bool = compare.le(pa,ps)',b'pvalid:bool = compare.le(ps,pa)',1,(3,1,[(1,3,2,1),old.ZERO])),
            (deps[0],b'fn native_linux_div64_s64_scalar_v1(n:i64,d:i64) -> (i64) effects(trap) entry(start)\nblock start(n:i64,d:i64)\n  q:i64 = int.div.checked(n,d)',b'fn native_linux_div64_s64_scalar_v1(n:i64,d:i64) -> (i64) effects(trap) entry(start)\nblock start(n:i64,d:i64)\n  q:i64 = int.add.wrap(n,d)',0,(0,2,[(0,7,0,1)]))
        ]
        for j,(raw,before,after,which,witness) in enumerate(mutations):
            assert raw.count(before)==1
            m=td/f'm{j}.o';object_file(compiler,raw.replace(before,after),m)
            os=objs[:];os[which]=m
            f=linked(td/f'm{j}.so',*os)
            assert old.call(f,witness)!=old.model(*witness),j
        rec={'status':'PASS','scope':'ordinary original polynomial typed direct shared mult_frac and signed divide numerical reuse',
            'source_sha256':sha(source),'compiler_sha256':PIN,'prior_source_sha256':sha(prior),'prior_object_sha256':prev_obj,'prior_linked_sha256':prev_so,
            'dependency_object_sha256':[sha(o.read_bytes()) for o in objs[:-1]],'caller_object_sha256':sha(objs[-1].read_bytes()),
            'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
            'old_historical_transcript_byte_identical':True,'valid_c_defined_rows':good,'undefined_arithmetic_rows':bad,'new_and_prior_no_write_undefined_calls':bad*4,
            'original_ubsan_controls':ub,'malformed_no_write_calls':malformed,
            'typed_external_relocations':{D:2,F:1,M:1},'missing_each_provider_link_refused':True,'typed_mismatch_compile_refused':True,
            'wrong_same_name_provider_mutants_detected':len(mutations),
            'prior_source_bytes':len(prior),'linked_caller_source_bytes':len(source),'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))

if __name__=='__main__':main()
