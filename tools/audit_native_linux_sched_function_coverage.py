#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Index immutable V1–V10 copied-value evidence, not kernel replacement coverage."""
import argparse
import ast
import hashlib
import json
import re
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
MAP=ROOT/'compatibility/native-linux-sched-function-targets-v1.tsv'
LEDGER=ROOT/'validation/native-linux-sched-function-coverage-v1-20261224/ledger.json'
UPSTREAM={
 'kernel/sched/core.c':'original/core.c','include/linux/sched/prio.h':'original/prio.h',
 'kernel/sched/fair.c':'fair_original/fair.c','kernel/sched/sched.h':'fair_original/sched.h',
 'kernel/sched/pelt.c':'pelt_original/pelt.c','kernel/sched/pelt.h':'pelt_original/pelt.h',
 'kernel/sched/deadline.c':'deadline_original/deadline.c','include/linux/sched/deadline.h':'deadline_original/deadline.h',
 'kernel/sched/rt.c':'rt_original/rt.c','kernel/sched/loadavg.c':'loadavg_original/loadavg.c',
 'include/linux/sched/loadavg.h':'loadavg_original/loadavg.h','kernel/sched/cputime.c':'cputime_original/cputime.c',
 'lib/math/div64.c':'cputime_original/div64.c','kernel/sched/cpupri.c':'priority_original/cpupri.c',
 'include/linux/sched/rt.h':'priority_original/rt.h',
}

def sha(data):return hashlib.sha256(data).hexdigest()

def generate(target_map, originals=None):
    rows={}
    for line in target_map.read_text().splitlines():
        if line.startswith('#'):continue
        name,targets=line.split('\t');assert name not in rows
        values=targets.split(';');assert len(values)==len(set(values)) and values
        for value in values:
            file,symbol=value.split('::');assert file in UPSTREAM
            symbol=symbol.split('#')[0];assert re.fullmatch(r'\w+',symbol)
            if originals:
                content=(originals/UPSTREAM[file]).read_text()
                assert re.search(r'\b'+re.escape(symbol)+r'\b',content),value
        rows[name]=values
    hires={}
    for file in sorted((ROOT/'src').glob('linux_sched_*.hepta')):
        data=file.read_bytes();digest=sha(data)
        assert digest not in hires
        exports=re.search(rb'^exports\(([^)]+)\)',data,re.M)
        assert exports,file
        hires[digest]=(str(file.relative_to(ROOT)),len(exports[1].split(b',')))
    roster=[]
    reports=[]
    for i in range(1,11):
        suffix=f'_v{i}' if i>1 else ''
        entry=ROOT/f'tools/replay_native_linux_sched_values{suffix}.py'
        key='TRANCHES' if i==1 else 'EXT'
        roster.extend(next(ast.literal_eval(n.value) for n in ast.parse(entry.read_text()).body
                         if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id==key))
        rep=ROOT/f'validation/native-linux-sched-values-suite-v{i}-20261224/full-source-report.json'
        if not rep.exists() and i==1:rep=ROOT/'validation/native-linux-sched-values-suite-20261224/full-source-report.json'
        if not rep.exists():raise FileNotFoundError(rep)
        report=json.loads(rep.read_bytes());assert report['full_upstream_verified'] is True
        # Each overlay report holds extension results; V1 holds results.
        reports.extend(report.get('extension_results',report.get('results',[])))
    assert len(roster)==len(rows)==len(reports)==61
    assert {n for n,_,_ in roster}==set(rows)=={r['name'] for r in reports}
    cold={r['name']:r for r in reports}
    records=[];used=set()
    for name,folder,_ in roster:
        path=ROOT/'validation'/folder/'receipt.json'
        raw=path.read_bytes();r=json.loads(raw);digest=sha(raw)
        assert r['status']=='PASS' and r['live_scheduler_calls']==0 and r['deployment'] is False
        assert r.get('full_upstream_verified',r.get('upstream_full_blob_verified')) is True
        count=r.get('comparison_cases',r.get('scale_cases',0)+r.get('update_cases',0))
        c=cold[name];assert c['status']=='PASS' and c['saved_receipt_sha256']==c['uncached_replay_receipt_sha256']==digest
        assert c['comparison_cases']==count
        candidate=r.get('source_sha256',r.get('native_source_sha256'));own=[]
        if candidate:own=[hires[candidate][0]];used.add(candidate)
        providers=r.get('provider_identities',r.get('linked_primitive_hashes',r.get('linked_primitive_object_hashes',{})))
        linked=[]
        for p in providers.values():
            src=p['source'];assert re.fullmatch(r'[0-9a-f]{64}',p['object'])
            linked.append(hires[src][0]);used.add(src)
        comp='single_candidate'
        if linked:
            assert r['linked_shared_cold_identical'] is True
            comp='linked_copied_composition'
        elif name=='linux_sched_cputime_sequence_lp64_v1':
            assert r['linked_shared_cold_identical'] is True and own
            comp='serial_same_candidate'
        else:assert own
        records.append(dict(name=name,receipt=str(path.relative_to(ROOT)),receipt_sha256=digest,comparison_cases=count,
                            direct_candidate_source=own,linked_provider_sources=sorted(set(linked)),evidence_kind=comp))
    assert len(used)==47,'V1–V10 candidate module count drift'
    result=dict(status='PASS',scope='V1–V10 userspace copied-value candidate evidence; target map is a manual source/projection index, not a kernel coverage denominator',
                target_map_sha256=sha(target_map.read_bytes()),linux_pin='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
                tranches=len(records),comparison_cases_sum=sum(r['comparison_cases'] for r in records),
                unique_target_symbols=len(set(t.split('#')[0] for v in rows.values() for t in v)),
                scoped_target_entries=len(set(t for v in rows.values() for t in v)),
                candidate_modules=len(used),ordinary_native_exports=sum(hires[d][1] for d in used),
                direct_candidate_rows=sum(bool(r['direct_candidate_source']) for r in records),
                linked_copied_composition_rows=sum(r['evidence_kind']=='linked_copied_composition' for r in records),
                serial_same_candidate_rows=sum(r['evidence_kind']=='serial_same_candidate' for r in records),
                live_scheduler_calls=0,actual_replaced_original_kernel_functions=0,deployment=False,rows=records)
    assert result['comparison_cases_sum']==1038592
    return (json.dumps(result,indent=2,sort_keys=True)+'\n').encode()

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--target-map',type=Path,default=MAP)
    p.add_argument('--originals',type=Path,help='optional root of retained original source directories; checks target token presence only')
    p.add_argument('--check',action='store_true')
    args=p.parse_args()
    data=generate(args.target_map,args.originals)
    if args.check:assert data==LEDGER.read_bytes(),'ledger drift'
    else:LEDGER.parent.mkdir(parents=True,exist_ok=True);LEDGER.write_bytes(data)
    print('PASS: 61 indexed receipts; no native deployment or kernel replacements.')
if __name__=='__main__':main()
