#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact pinned coefficient bounds, monotonicity and non-semigroup witnesses on supplied integers."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_pelt_decay_v1_native import ROOT,COEFF,verify,oracle,model,PIN,MAX,sha,run
from test_linux_sched_pelt_decay_scalar_v1_native import NAME,typed
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
Q=1<<32
def bounded(v,n,d):
    if n>2016:
        assert d==0
        # Since n>2016, ideal <=v/2^63<2; no enormous integer exponents needed.
        return
    k,r=divmod(n,32);w=v>>k
    # Exact algebra for I=v*2^(-n/32), compare 32nd powers of nonnegative rationals.
    assert ((d<<k)**32<<r)<=v**32
    ub=d*Q+2*Q+2*w
    assert (v*Q)**32<((ub<<k)**32<<r)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;verify(a.original)
    coef=tuple(int(x,16) for x in re.findall(r'0x[0-9a-f]+',(a.original/'sched-pelt.h').read_text()));assert coef==COEFF
    one=two=0
    for r,t in enumerate(coef):
        assert (t**32<<r)<=Q**32<=((t+2)**32<<r)
        if Q**32<=((t+1)**32<<r):one+=1
        else:two+=1
    assert all(coef[i]>=coef[i+1] for i in range(31)) and 2*coef[-1]>=coef[0] and coef[0]==Q-1
    src=(ROOT/'src'/(NAME+'.hepta')).read_bytes();r=json.loads((ROOT/'validation/native-linux-sched-pelt-decay-scalar-v1-20261224/receipt.json').read_text())
    objs=[objbuild(co,src,b,'cold-'+q) for q in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(src)==r['source_sha256'] and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'link-'+str(i)) for i,o in enumerate(objs)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fs=[typed(l) for l in libs]
    cs=[oracle(b,o) for o in ('O0','O2')];ub=b/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',b/'O0.c','-o',ub]);uf=C.CDLL(str(ub)).oracle;uf.argtypes=[C.c_uint64,C.c_uint64];uf.restype=C.c_uint64;cs.append(uf)
    digest=hashlib.sha256();cases=0
    def eval(v,n):
        nonlocal cases
        d=model(v,n);assert all(f(v,n)==d for f in fs+cs);bounded(v,n,d);cases+=1;digest.update(struct.pack('<3Q',v,n,d));return d
    for v in (1,47742,MAX):
        prev=v
        for n in range(2018):
            d=eval(v,n);assert d<=prev;prev=d
        assert prev==0
    assert eval(MAX,2015)==1 and eval(MAX,2016)==0
    assert eval(MAX,0)==MAX-((MAX+Q-1)//Q) and eval(1,0)==0 # original zero-period is not identity
    rng=random.Random(0x3920);pairs=0
    for i in range(1024):
        n=rng.randrange(2048);lo,hi=sorted((rng.randrange(1<<64),rng.randrange(1<<64)))
        assert eval(lo,n)<=eval(hi,n);pairs+=1
    assert eval(MAX,MAX)==0
    examples=[(2,1,1),(100,33,63),(47742,1,63),(MAX,2,20)]
    examples += [(rng.randrange(1<<64),rng.randrange(100),rng.randrange(100)) for _ in range(128)]
    lt=gt=eq=0;witness={}
    for v,n,m in examples:
        z=eval(v,n);serial=eval(z,m);direct=eval(v,n+m)
        if serial<direct:lt+=1;witness.setdefault('serial_smaller',[v,n,m,serial,direct])
        elif serial>direct:gt+=1;witness.setdefault('serial_larger',[v,n,m,serial,direct])
        else:eq+=1
    assert lt and gt and witness=={'serial_smaller':[2,1,1,0,1],'serial_larger':[100,33,63,12,11]}
    report=dict(status='PASS',scope='exact coefficient and conditional supplied PELT decay bounds, no real scheduling or state',comparison_cases=cases,coefficient_checks=32,coefficient_error_at_most_one=one,coefficient_error_one_to_two=two,monotonic_value_pair_cases=pairs,composition_serial_smaller=lt,composition_serial_larger=gt,composition_equal=eq,composition_witnesses=witness,zero_period_nonidentity=True,effective_zero_cutoff=2016,source_sha256=sha(src),native_object_sha256=sha(objs[0].read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
