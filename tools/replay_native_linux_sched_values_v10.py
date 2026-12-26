#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expanded ordinary Linux scheduler replay suite V10, preserving V9 baseline."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from replay_native_linux_sched_values import PIN,ROOT
EXT=[
 ('linux_sched_reweight_eevdf_chain_lp64_v1','native-linux-sched-reweight-eevdf-chain-v1-20261224',{'fair-original':'fair','pelt-original':'pelt','lag-original':'lag'}),
 ('linux_sched_pelt_decayed_chain_lp64_v1','native-linux-sched-pelt-decayed-chain-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_pelt_attach_chain_lp64_v1','native-linux-sched-pelt-attach-chain-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_pelt_attach_roundtrip_lp64_v1','native-linux-sched-pelt-attach-roundtrip-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
]
SOURCE_NAMES=('nice','fair','pelt','deadline','rt','uclamp','loadavg','cputime','priority','lag')
def sha(data):return hashlib.sha256(data).hexdigest()
def checked_run(args,dest,label,timeout):
    p=subprocess.run(args,cwd=ROOT,capture_output=True,timeout=timeout)
    (dest/(label+'.stdout')).write_bytes(p.stdout);(dest/(label+'.stderr')).write_bytes(p.stderr)
    if p.returncode:raise RuntimeError((label,p.returncode,p.stderr.decode(errors='replace')[-2000:]))
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in SOURCE_NAMES:p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();sources={n:getattr(a,n+'_original') for n in SOURCE_NAMES}
    assert all(sources.values()) or not any(sources.values()),'supply all ten original dirs or use fixture-only replay'
    full=all(sources.values());compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    dest=a.build.resolve();assert ROOT not in dest.parents and dest!=ROOT
    dest.mkdir(parents=True,exist_ok=True);assert not any(dest.iterdir()),'fresh empty build directory required'
    ext=[]
    for index,(name,folder,mapping) in enumerate(EXT,1):
        entry=ROOT/'tests'/('test_'+name+'_native.py');saved_path=ROOT/'validation'/folder/'receipt.json'
        run_dir=dest/('ext-'+str(index).zfill(2)+'-'+name)
        args=[sys.executable,str(entry),'--compiler',str(compiler),'--build',str(run_dir)]
        if full:
            for option,n in mapping.items():args.extend(['--'+option,str(sources[n].resolve())])
        checked_run(args,dest,'ext-'+str(index).zfill(2),180)
        produce=(run_dir/'receipt.json').read_bytes();saved=saved_path.read_bytes()
        current=json.loads(produce);expected=json.loads(saved)
        assert current['status']=='PASS' and current['deployment'] is False and current['live_scheduler_calls']==0
        if not full:
            assert expected['full_upstream_verified'] is True;expected['full_upstream_verified']=False
        assert current==expected,(name,sorted(k for k in set(current)|set(expected) if current.get(k)!=expected.get(k)))
        if full:assert produce==saved,(name,'receipt bytes differ')
        ext.append({'name':name,'status':'PASS','comparison_cases':current['comparison_cases'],
           'saved_receipt_sha256':sha(saved),'uncached_replay_receipt_sha256':sha(produce),'receipt_exact_except_provenance_mode':True})
        print(f'extension {index}/{len(EXT)} {name} PASS',flush=True)
    prior=[sys.executable,str(ROOT/'tools/replay_native_linux_sched_values_v9.py'),'--compiler',str(compiler),'--build',str(dest/'base-v9')]
    if full:
        for n in SOURCE_NAMES:prior.extend(['--'+n+'-original',str(sources[n].resolve())])
    checked_run(prior,dest,'base-v9',3000)
    report_path=dest/'base-v9/report.json';report=report_path.read_bytes();base=json.loads(report)
    committed_name='full-source-report.json' if full else 'fixture-only-report.json'
    committed=(ROOT/'validation/native-linux-sched-values-suite-v9-20261224'/committed_name).read_bytes()
    assert report==committed,'V9 aggregate report must remain exact'
    assert base['tranches']==57 and base['status']=='PASS'
    total=base['comparison_cases_sum']+sum(t['comparison_cases'] for t in ext)
    result={'status':'PASS','base_v9_tranches':57,'base_v9_exact_report_sha256':sha(report),'extension_tranches':len(ext),
       'tranches':57+len(ext),'comparison_cases_sum':total,'compiler_sha256':PIN,'all_receipts_equal_except_mode':True,
       'full_upstream_verified':full,'extension_results':ext,'live_scheduler_calls':0,'deployment':False}
    (dest/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':'PASS','tranches':result['tranches'],'comparison_cases_sum':total,'full_upstream_verified':full},sort_keys=True))
if __name__=='__main__':main()
