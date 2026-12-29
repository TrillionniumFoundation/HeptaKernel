#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary anonymous supplied Adler checksum fixed protected host stack."""
import argparse,json,re,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_supplied_adler32_v1_native import ROOT,N,LOCK,PROVIDER_LOCK,DIV,UA,IMP
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
HOST=ROOT/'tests/fixtures/linux_sched_supplied_adler32_stack_v1/guard.c'
PRIOR=ROOT/'validation/native-linux-sched-supplied-adler32-v1-20261224/receipt.json'
ENTRY='native_'+N
def check_guard(b,so,k):
    exe=b/f'guard-{k}';run(['gcc','-O2','-pthread','-Wall','-Wextra',HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU '+ENTRY.encode()+rb'$',run(['nm','-D',exe]),re.M)
    proc=subprocess.run([str(exe)],capture_output=True,timeout=30)
    if proc.returncode:out={'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr_sha256':sha(proc.stderr)}
    else:
        out=json.loads(proc.stdout);assert out=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'read_only_input_bytes':16384,'actual_calls':22,'stack_guard_faults':2,'input_guard_faults':2}
    return out,sha(exe.read_bytes())
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--provider-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());root=a.provider_bundle.resolve();co=a.compiler.resolve();lock=json.loads(PROVIDER_LOCK.read_text());assert sha(co.read_bytes())==PIN
    prior=PRIOR.read_bytes();assert sha(prior)=='02ebe20f871ead2269bd7adbb352a78dfd3ee26a77a4e6b8ae132ef4d58c1af1';r=json.loads(prior)
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();div=(root/DIV).read_bytes();ua=(root/UA).read_bytes();assert sha(s)==r['source_sha256'] and all((sha(x),blob(x))==(lock['paths'][n]['sha256'],lock['paths'][n]['blob']) for x,n in ((div,DIV),(ua,UA)))
    pairs=[[compile_hia(co,x,b,tag+'-'+k,imp) for k in ('a','b')] for x,tag,imp in [(s,'caller',IMP),(div,'div',{}),(ua,'unaligned',{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(t[0].read_bytes()) for t in pairs]==[r['native_object_sha256'],r['providers'][DIV],r['providers'][UA]]
    names,count=names_count([s,div,ua]);results=[]
    for k,order in enumerate(([t[0] for t in pairs],[t[1] for t in pairs[::-1]])):
        so=b/f'native-{k}.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*order]);assert b'There are no relocations' in run(['readelf','-Wr',so])
        static=analyze(so,count,names);g,eh=check_guard(b,so,k);results.append({'order':k,'static':static,'guard':g,'library_sha256':sha(so.read_bytes()),'consumer_sha256':eh})
    guarded=all(t['guard']['status']=='PASS' for t in results);gate=all(t['static']['entries'][ENTRY]['old_16KiB_engineering_bound_pass'] for t in results)
    out=dict(status='PASS' if guarded and gate else 'HOLD',scope='ordinary anonymous supplied checksum values, user-mode guarded host only, no actual compression/kernel/security',guarded_host_pass=guarded,old_engineering_gate_pass=gate,results=results,prior_receipt_sha256=sha(prior),guard_source_sha256=sha(HOST.read_bytes()),live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'guards':[t['guard'] for t in results],'entries':[t['static']['entries'][ENTRY] for t in results]},sort_keys=True))
if __name__=='__main__':main()
