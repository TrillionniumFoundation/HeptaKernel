#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Index the latest decimal and mathematical evidence without conflating reference classes."""
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];MAP=ROOT/'compatibility/native-linux-sched-post-v10-extension3-targets-v1.tsv';OUT=ROOT/'validation/native-linux-sched-post-v10-extension3-20261224/ledger.json';BASE=ROOT/'validation/native-linux-sched-post-v10-extension2-20261224/ledger.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
SRC={'loadavg-decimal-values-v1':('linux_sched_loadavg_decimal_values_v1',),'decimal-pair-chain-v1':('linux_sched_decimal_pair_at_v1','linux_sched_loadavg_decimal_values_v2','linux_sched_uptime_decimal_values_v1'),'psi-decimal-values-v1':('linux_sched_psi_decimal_values_v1',)}
CLASSES=('pinned_original_c_function_or_sequence','original_c_numeric_fields_plus_libc_format_reference','libc_format_reference_only','independent_model_native_only')
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(('blob %d\0'%len(b)).encode()+b).hexdigest()
def ident(path):
    b=(ROOT/path).read_bytes();return dict(path=str(path),sha256=sha(b),git_blob=blob(b))
def generate(m):
    assert json.loads(BASE.read_text())['tranches']==15
    rows=[];seen=set()
    for line in m.read_text().splitlines():
        if line.startswith('#'):continue
        name,test,scope,kind=line.split('\t');assert name not in seen;seen.add(name)
        rp=Path('validation/native-linux-sched-'+name+'-20261224/receipt.json');r=json.loads((ROOT/rp).read_text());assert r['status']=='PASS' and r['compiler_sha256']==PIN and r['deployment'] is False and r['live_scheduler_calls']==0
        total=r['comparison_cases'];counts=dict.fromkeys(CLASSES,0)
        if kind=='original':assert r['full_upstream_verified'] is True;counts[CLASSES[0]]=total
        elif kind=='format':assert r['full_upstream_verified'] is True;counts[CLASSES[1]]=r['raw_projection_chain_cases'];counts[CLASSES[2]]=r['direct_field_cases']
        elif kind=='pair':assert r['full_upstream_verified'] is True;counts[CLASSES[1]]=r['loadavg_v2_cases']+r['uptime_cases'];counts[CLASSES[3]]=r['standalone_pair_cases']
        else:assert kind=='model';counts[CLASSES[3]]=total
        assert sum(counts.values())==total
        src=[]
        assert (scope=='candidate')==(name in SRC)
        for n in SRC.get(name,()):
            v=ident(Path('src')/(n+'.hepta'));p=r['provider_identities'][n];assert v['sha256']==p['source'];v['native_object_sha256']=p['object'];src.append(v)
        rows.append(dict(name=name,scope=scope,receipt=ident(rp),test=ident(Path('tests')/('test_linux_sched_'+test+'_native.py')),new_sources=src,comparison_case_sum=total,reference_class_counts=counts,finite_mathematical_model_checks_separate=r.get('finite_model_proof_checks',0)))
    assert len(rows)==10 and set(SRC)<=seen
    d=dict(status='PASS',scope='10 evidence rows, not unique original coverage or kernel adoption',previous_ledger_sha256=sha(BASE.read_bytes()),target_map_sha256=sha(m.read_bytes()),rows=rows,rows_count=len(rows),candidate_rows=sum(r['scope']=='candidate' for r in rows),test_only_rows=sum(r['scope']=='test_only' for r in rows),new_hia_sources=sum(len(r['new_sources']) for r in rows),comparison_case_sum=sum(r['comparison_case_sum'] for r in rows),reference_class_counts={k:sum(r['reference_class_counts'][k] for r in rows) for k in CLASSES},finite_mathematical_model_checks_separate=sum(r['finite_mathematical_model_checks_separate'] for r in rows),actual_original_kernel_replacements=0,live_scheduler_calls=0,deployment=False)
    return (json.dumps(d,sort_keys=True,indent=2)+'\n').encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--target-map',type=Path,default=MAP);p.add_argument('--check',action='store_true');a=p.parse_args();d=generate(a.target_map)
    if a.check:assert d==OUT.read_bytes()
    else:OUT.parent.mkdir(parents=True,exist_ok=True);OUT.write_bytes(d)
    print('PASS: 10 indexed rows; separate reference classes; zero replacements')
if __name__=='__main__':main()
