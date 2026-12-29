#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed ordinary calc_load_n scalar composition using actual calc_load import."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX
from test_linux_sched_loadavg_values_lp64_v1_native import check,oracle,cref,power,average
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_calc_load_n_scalar_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
BASE=ROOT/'src/linux_sched_loadavg_values_lp64_v1.hepta'
PROVIDER='linux_sched_calc_load_scalar_lp64_v1'
BR=ROOT/'validation/native-linux-sched-loadavg-values-v1-20261224/receipt.json'
PR=ROOT/'validation/native-linux-sched-calc-load-scalar-v1-20261224/receipt.json'
LOCK=ROOT/'compatibility/native-linux-sched-loadavg-values-v1-source-lock.json'
M32=(1<<32)-1
def model(load,exp,active,n):return average(load,power(exp,11,n),active)
def typed(lib):
    f=getattr(lib,'native_'+NAME);f.argtypes=[C.c_uint64]*3+[C.c_uint32];f.restype=C.c_uint64;return f
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'REL (Relocatable file)' in run(['readelf','-Wh',obj]).decode()
    assert run(['nm','-u',obj]).decode().split()==['U','native_'+PROVIDER]
    reloc=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(reloc)==1 and 'R_X86_64_PLT32' in reloc[0] and 'native_'+PROVIDER in reloc[0]
    return obj
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    src=SRC.read_bytes();base=BASE.read_bytes();pb=(ROOT/'src'/(PROVIDER+'.hepta')).read_bytes()
    br=json.loads(BR.read_text());pr=json.loads(PR.read_text())
    assert br['status']==pr['status']=='PASS' and br['source_sha256']==sha(base) and pr['source_sha256']==sha(pb)
    assert br['source_lock_sha256']==sha(LOCK.read_bytes())
    for n in ('fixed_power','rounded_product'):
        pat=rb'^fn '+n.encode()+rb'\([\s\S]*?^end$'
        assert re.search(pat,src,re.M).group(0)==re.search(pat,base,re.M).group(0)
    ps=[objbuild(compiler,pb,b,'provider-'+v) for v in ('a','b')]
    assert ps[0].read_bytes()==ps[1].read_bytes() and sha(ps[0].read_bytes())==pr['native_object_sha256']
    xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')];assert xs[0].read_bytes()==xs[1].read_bytes()
    old=objbuild(compiler,base,b,'base');assert sha(old.read_bytes())==br['native_object_sha256']
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(xs[0])],capture_output=True)
    assert missing.returncode and PROVIDER in missing.stderr.decode()
    bad=src.replace(b'(u64,u64,u64) -> (u64) effects(trap)',b'(u64,u32,u64) -> (u64) effects(trap)',1)
    mismatch=subprocess.run([str(compiler)],input=bad,env={'PATH':''},capture_output=True);assert mismatch.returncode!=0
    libs=[linked([xs[i],ps[i],old],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[typed(v) for v in libs];oldfn=export(libs[0],'linux_sched_loadavg_values_lp64_v1')
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)];rng=random.Random(0x10f)
    edge=[0,1,1023,1024,1884,2014,2037,2047,2048,2049,MAX]
    rows=[(l,e,t,n) for l,e,t in [(0,1884,2048),(2048,2014,0),(MAX,MAX,1),(1,2037,MAX),(0,0,0)]
          for n in (0,1,2,3,31,32,63,64,1<<31,M32-1,M32)]
    rows.extend((l,e,t,n) for l in edge for e in edge for t in (0,1,l,MAX) for n in (0,1,31,M32))
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(3))+(rng.randrange(1<<32),) for _ in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);extended=row+(11,)
        assert all(cref(c,extended)[3]==want for c in cs)
        assert call(oldfn,extended,6,skew=i%8)[1][3]==want
        assert all(f(*row)==want for f in fs)
        digest.update(struct.pack('<5Q',*row,want))
    muts={
       'fixed_fraction':(b'frac:u64 = const() {"value":11}',b'frac:u64 = const() {"value":10}',(0,0,1,0)),
       'power_round':(b'rounded:u64 = int.add.wrap(prod,half)',b'rounded:u64 = int.sub.wrap(prod,half)',(0,2014,2048,2)),
       'power_square':(b'squared:u64 = call(sx,sx,sf,sh)',b'squared:u64 = call(sr,sx,sf,sh)',(0,1884,2048,2))}
    detected=[]
    for label,(prev,new,row) in muts.items():
        assert src.count(prev)==1;mo=caller(compiler,src.replace(prev,new),b,'mut-'+label)
        mf=typed(linked([mo,ps[0]],b,'mut-'+label));assert mf(*row)!=model(*row);detected.append(label)
    mut=pb.replace(b'increasing:bool = compare.le(load,active)',b'increasing:bool = compare.gt(load,active)',1)
    mp=objbuild(compiler,mut,b,'wrong-provider')
    assert sha(mut)!=pr['source_sha256'] and sha(mp.read_bytes())!=pr['native_object_sha256']
    mf=typed(linked([xs[0],mp],b,'wrong-provider'));row=(0,1884,1,1)
    assert mf(*row)!=model(*row);detected.append('same_name_provider_round')
    report={'status':'PASS','scope':'pure typed calc_load_n scalar with actual typed calc_load native import, no real scheduler or global state',
     'comparison_cases':len(rows),'compiled_mutants_detected':detected,'provider_refusals':['missing_provider_link','typed_width_mismatch_compile','wrong_provider_identity'],
     'typed_relocations':1,'typed_import':'native_'+PROVIDER,'typed_scalar_export':'native_'+NAME,
     'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
     'provider_identities':{'calc_load':{'source':sha(pb),'object':sha(ps[0].read_bytes())}},
     'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'base_source_sha256':sha(base),'base_object_sha256':sha(old.read_bytes()),
     'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
     'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
