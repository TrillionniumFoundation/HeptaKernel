#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay all ordinary native Linux scheduler arithmetic tranches as one entry point."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
# Each item = native test module suffix, immutable saved receipt directory, external source argument map.
TRANCHES=[
 ('linux_sched_nice_values_v1','native-linux-sched-nice-v1-20261224',{'original':'nice'}),
 ('linux_sched_pelt_decay_v1','native-linux-sched-pelt-v1-20261224',{'original':'pelt'}),
 ('linux_sched_pelt_segments_v1','native-linux-sched-pelt-segments-v1-20261224',{'original':'pelt'}),
 ('linux_sched_fair_delta_lp64_v1','native-linux-sched-fair-delta-v1-20261224',{'original':'fair'}),
 ('linux_sched_load_values_lp64_v1','native-linux-sched-load-values-v1-20261224',{'original':'fair'}),
 ('linux_sched_pelt_average_lp64_v1','native-linux-sched-pelt-average-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_pelt_accumulate_values_lp64_v1','native-linux-sched-pelt-accumulate-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_pelt_update_clock_values_lp64_v1','native-linux-sched-pelt-clock-values-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_vruntime_values_v1','native-linux-sched-vruntime-values-v1-20261224',{'original':'fair'}),
 ('linux_sched_vruntime_eligible_values_lp64_v1','native-linux-sched-vruntime-eligible-v1-20261224',{'original':'fair'}),
 ('linux_sched_vruntime_average_values_lp64_v1','native-linux-sched-vruntime-average-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_fair_chain_lp64_v1','native-linux-sched-fair-chain-v1-20261224',{'nice-original':'nice','fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_util_est_values_lp64_v1','native-linux-sched-util-est-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_capacity_values_lp64_v1','native-linux-sched-capacity-values-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_util_change_values_v1','native-linux-sched-util-change-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_utilization_chain_lp64_v1','native-linux-sched-utilization-chain-v1-20261224',{'fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_bandwidth_values_lp64_v1','native-linux-sched-bandwidth-values-v1-20261224',{'nice-original':'nice','fair-original':'fair','pelt-original':'pelt'}),
 ('linux_sched_deadline_values_lp64_v1','native-linux-sched-deadline-values-v1-20261224',{'fair-original':'fair','deadline-original':'deadline'}),
 ('linux_sched_grub_reclaim_values_lp64_v1','native-linux-sched-grub-values-v1-20261224',{'fair-original':'fair','deadline-original':'deadline'}),
 ('linux_sched_deadline_chain_lp64_v1','native-linux-sched-deadline-chain-v1-20261224',{'nice-original':'nice','fair-original':'fair','pelt-original':'pelt','deadline-original':'deadline'}),
]
def sha(data):return hashlib.sha256(data).hexdigest()
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True,help='exact previously qualified ordinary disjoint compiler')
    p.add_argument('--build',type=Path,required=True,help='fresh isolated build directory outside source tree')
    for n in ('nice','fair','pelt','deadline'):
        p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args()
    sources={n:getattr(a,n+'_original') for n in ('nice','fair','pelt','deadline')}
    assert all(sources.values()) or not any(sources.values()),'supply all original source dirs or use fixture-only replay'
    full=all(sources.values())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    dest=a.build.resolve();assert ROOT not in dest.parents and dest!=ROOT,'isolated external build required'
    dest.mkdir(parents=True,exist_ok=True);assert not any(dest.iterdir()),'fresh empty build directory required'
    results=[];total=0
    for i,(name,folder,mapping) in enumerate(TRANCHES,1):
        entry=ROOT/'tests'/('test_'+name+'_native.py')
        saved_path=ROOT/'validation'/folder/'receipt.json'
        run_dir=dest/(str(i).zfill(2)+'-'+name)
        args=[sys.executable,str(entry),'--compiler',str(compiler),'--build',str(run_dir)]
        if full:
            for option,n in mapping.items():
                args.extend(['--'+option,str(sources[n].resolve())])
        proc=subprocess.run(args,cwd=ROOT,capture_output=True,timeout=180)
        (dest/(str(i).zfill(2)+'.stdout')).write_bytes(proc.stdout)
        (dest/(str(i).zfill(2)+'.stderr')).write_bytes(proc.stderr)
        if proc.returncode:raise RuntimeError((name,proc.returncode,proc.stderr.decode(errors='replace')[-2000:]))
        produced=(run_dir/'receipt.json').read_bytes();saved=saved_path.read_bytes()
        current=json.loads(produced);expected=json.loads(saved)
        assert current['status']=='PASS' and current['deployment'] is False and current['live_scheduler_calls']==0
        # Full original source provenance is the sole expected receipt difference in fixture-only mode.
        if not full:
            for key in ('full_upstream_verified','upstream_full_blob_verified'):
                if key in expected:
                    assert expected[key] is True;expected[key]=False
        assert current==expected,(name,sorted(k for k in set(current)|set(expected) if current.get(k)!=expected.get(k)))
        if full:assert produced==saved,(name,'receipt bytes differ')
        count=current.get('comparison_cases',current.get('scale_cases',0)+current.get('update_cases',0))
        total+=count
        results.append({'name':name,'status':'PASS','comparison_cases':count,'saved_receipt_sha256':sha(saved),
            'uncached_replay_receipt_sha256':sha(produced),'receipt_exact_except_provenance_mode':True})
        print(f'{i:02d}/{len(TRANCHES)} {name} PASS ({count})',flush=True)
    report={'status':'PASS','tranches':len(results),'comparison_cases_sum':total,'compiler_sha256':PIN,
       'full_upstream_verified':full,'all_receipts_equal_except_mode':True,'results':results,
       'live_scheduler_calls':0,'deployment':False}
    (dest/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':'PASS','tranches':len(results),'comparison_cases_sum':total,'full_upstream_verified':full},sort_keys=True))
if __name__=='__main__':main()
