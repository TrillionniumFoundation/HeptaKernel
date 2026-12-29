#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary user-space 16KiB guard and conservative fixed-frame evidence."""
import argparse,json,re,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_supplied_xxh64_v1_native import ROOT,N,LOCK,ROT,UA,IMP
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze,exact_cmov
HOST=ROOT/'tests/fixtures/linux_sched_supplied_xxh64_stack_v1/guard.c'
PRIOR=ROOT/'validation/native-linux-sched-supplied-xxh64-v1-20261224/receipt.json'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());root=a.source_bundle.resolve();co=a.compiler.resolve()
    lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN
    prior=PRIOR.read_bytes();assert sha(prior)=='e787631b5b1d11ea1f595978b9ace1cc52ee0a84245a4d150bc07c52d8acffd4';r=json.loads(prior)
    raw=[((ROOT/'src'/(N+'.hepta')).read_bytes(),'caller',IMP),((root/ROT).read_bytes(),'rotate',{}),((root/UA).read_bytes(),'unaligned',{})]
    assert sha(raw[0][0])==r['source_sha256']
    for (x,tag,im),key in zip(raw[1:],(ROT,UA)):assert (sha(x),blob(x))==(lock['paths'][key]['sha256'],lock['paths'][key]['blob'])
    pairs=[[compile_hia(co,x,b,tag+'-'+k,im) for k in ('a','b')] for x,tag,im in raw]
    assert all(a.read_bytes()==b.read_bytes() for a,b in pairs) and [sha(x[0].read_bytes()) for x in pairs]==[r['native_object_sha256'],r['providers'][ROT],r['providers'][UA]]
    names=set();count=0
    for x,tag,im in raw:
        names.update(re.search(rb'^exports\((.*)\)$',x,re.M)[1].decode().split(','));count+=len(re.findall(rb'^fn ',x,re.M))
    assert exact_cmov(bytes.fromhex('480f45c1'),'%rcx,%rax') and not exact_cmov(bytes.fromhex('480f4501'),'(%rcx),%rax') and not exact_cmov(bytes.fromhex('480f45e1'),'%rcx,%rsp') and not exact_cmov(bytes.fromhex('480f45c1'),'%rcx,%rsp')
    results=[]
    for k,order in enumerate(([x[0] for x in pairs],[x[1] for x in pairs[::-1]])):
        so=b/f'native-{k}.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*order])
        assert b'There are no relocations' in run(['readelf','-Wr',so])
        try:static=analyze(so,count,names)
        except (AssertionError,ValueError,IndexError,RuntimeError) as exc:static={'status':'STATIC_ANALYSIS_HOLD','reason':str(exc)}
        exe=b/f'guard-{k}';run(['gcc','-O2','-pthread','-Wall','-Wextra',HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe])
        assert re.search(rb'\bU native_'+N.encode()+rb'$',run(['nm','-D',exe]),re.M)
        proc=subprocess.run([str(exe)],capture_output=True,timeout=30)
        if proc.returncode:guard={'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr_sha256':sha(proc.stderr)}
        else:
            guard=json.loads(proc.stdout);assert guard=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':33,'guard_faults':2}
        results.append({'order':k,'library_sha256':sha(so.read_bytes()),'consumer_sha256':sha(exe.read_bytes()),'guard':guard,'static':static})
    entry='native_'+N
    status='PASS' if all(x['guard']['status']=='PASS' and x['static'].get('entries',{}).get(entry,{}).get('old_16KiB_engineering_bound_pass',False) for x in results) else 'HOLD'
    out=dict(status=status,scope='ordinary fixed user-mode stack only; no actual kernel stack, timer, system or production',prior_receipt_sha256=sha(prior),guard_source_sha256=sha(HOST.read_bytes()),ordinary_actual_guard_pass=all(x['guard']['status']=='PASS' for x in results),old_engineering_gate_pass=all(x['static'].get('entries',{}).get(entry,{}).get('old_16KiB_engineering_bound_pass',False) for x in results),results=results,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':status,'guard':[x['guard'] for x in results],'entry':[x['static'].get('entries',{}).get(entry) for x in results]},sort_keys=True))
if __name__=='__main__':main()
