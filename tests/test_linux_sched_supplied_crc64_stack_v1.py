#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed ordinary host stack and exact end-of-view guard evidence."""
import argparse,json,re,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_supplied_crc64_values_v1_native import ROOT,N,LOCK,BE,UA,IMP
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
HOST=ROOT/'tests/fixtures/linux_sched_supplied_crc64_stack_v1/guard.c'
PRIOR=ROOT/'validation/native-linux-sched-supplied-crc64-values-v1-20261224/receipt.json'
ENTRIES={'native_linux_sched_supplied_crc64_be_v1','native_linux_sched_supplied_crc64_nvme_v1'}
def check_guard(b,so,k):
    exe=b/f'guard-{k}';run(['gcc','-O2','-pthread','-Wall','-Wextra',HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe])
    imports=run(['nm','-D',exe]);assert all(re.search(rb'\bU '+name.encode()+rb'$',imports,re.M) for name in ENTRIES)
    proc=subprocess.run([str(exe)],capture_output=True,timeout=60)
    if proc.returncode:out={'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr_sha256':sha(proc.stderr)}
    else:
        out=json.loads(proc.stdout);assert out=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'read_only_input_bytes':16384,'actual_calls':38,'stack_guard_faults':2,'input_guard_faults':2}
    return out,sha(exe.read_bytes())
def names_count(raw):
    names=set();count=0
    for x in raw:names.update(re.search(rb'^exports\((.*)\)$',x,re.M)[1].decode().split(','));count+=len(re.findall(rb'^fn ',x,re.M))
    return names,count
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());root=a.source_bundle.resolve();co=a.compiler.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN
    prior=PRIOR.read_bytes();assert sha(prior)=='9b118d71341ef2dbc5215b23dc659567eeb392d372996978851306ab656f0556';r=json.loads(prior)
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();be=(root/BE).read_bytes();ua=(root/UA).read_bytes()
    assert sha(s)==r['source_sha256'];assert all((sha(x),blob(x))==(lock['paths'][k]['sha256'],lock['paths'][k]['blob']) for x,k in ((be,BE),(ua,UA)))
    pairs=[[compile_hia(co,x,b,tag+'-'+k,i) for k in ('a','b')] for x,tag,i in [(s,'caller',IMP),(be,'be',{}),(ua,'unaligned',{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(t[0].read_bytes()) for t in pairs]==[r['native_object_sha256'],r['providers'][BE],r['providers'][UA]]
    names,count=names_count([s,be,ua]);results=[]
    for k,order in enumerate(([x[0] for x in pairs],[x[1] for x in pairs[::-1]])):
        so=b/f'native-{k}.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*order]);assert b'There are no relocations' in run(['readelf','-Wr',so])
        static=analyze(so,count,names);g,eh=check_guard(b,so,k);results.append({'order':k,'static':static,'guard':g,'library_sha256':sha(so.read_bytes()),'consumer_sha256':eh})
    guarded=all(x['guard']['status']=='PASS' for x in results);gate=all(x['static']['entries'][n]['old_16KiB_engineering_bound_pass'] for x in results for n in ENTRIES)
    rec=dict(status='PASS' if guarded and gate else 'HOLD',scope='anonymous ordinary supplied CRC numerical host stack and guard only; IRQ/device/system/security/production excluded',guarded_host_pass=guarded,old_engineering_gate_pass=gate,results=results,prior_receipt_sha256=sha(prior),guard_source_sha256=sha(HOST.read_bytes()),live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'guards':[x['guard'] for x in results],'entries':[{n:x['static']['entries'][n] for n in sorted(ENTRIES)} for x in results]},sort_keys=True))
if __name__=='__main__':main()
