#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small immutable test-only mathematical evidence index with explicit count classes."""
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];MAP=ROOT/'compatibility/native-linux-sched-post-v10-extension4-targets-v1.tsv';OUT=ROOT/'validation/native-linux-sched-post-v10-extension4-20261224/ledger.json';BASE=ROOT/'validation/native-linux-sched-post-v10-extension3-20261224/ledger.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def ident(p):
    v=(ROOT/p).read_bytes();return dict(path=str(p),sha256=sha(v),git_blob=blob(v))
def generate(m):
    assert json.loads(BASE.read_text())['rows_count']==10
    rows=[];seen=set()
    for line in m.read_text().splitlines():
        if line.startswith('#'):continue
        n,t,k=line.split('\t');assert n not in seen;seen.add(n)
        rp=Path('validation/native-linux-sched-'+n+'-20261224/receipt.json');r=json.loads((ROOT/rp).read_text())
        assert r['status']=='PASS' and r['compiler_sha256']==PIN and r['full_upstream_verified'] is True and r['deployment'] is False and r['live_scheduler_calls']==0 and k in ('original','original_numeric_model_bytes')
        rows.append(dict(name=n,reference_class=k,receipt=ident(rp),test=ident(Path('tests')/('test_linux_sched_'+t+'_native.py')),comparison_cases=r['comparison_cases'],
          finite_integer_model_checks_separate=r.get('finite_integer_model_checks_separate',0),original_lookup_comparisons_separate=r.get('original_lookup_comparisons_separate',0),guarded_domain_refusals_separate=r.get('guarded_domain_refusals',0)))
    assert len(rows)==10
    d=dict(status='PASS',scope='10 test-only evidence rows, no new source or actual kernel coverage claim',rows=rows,rows_count=10,new_hia_sources=0,previous_ledger_sha256=sha(BASE.read_bytes()),target_map_sha256=sha(m.read_bytes()),
      comparison_case_sum=sum(r['comparison_cases'] for r in rows),pinned_original_c_function_or_sequence=sum(r['comparison_cases'] for r in rows if r['reference_class']=='original'),original_numeric_c_plus_independent_byte_reference=sum(r['comparison_cases'] for r in rows if r['reference_class']=='original_numeric_model_bytes'),
      finite_integer_model_checks_separate=sum(r['finite_integer_model_checks_separate'] for r in rows),original_lookup_comparisons_separate=sum(r['original_lookup_comparisons_separate'] for r in rows),explicit_guarded_domain_refusals_separate=sum(r['guarded_domain_refusals_separate'] for r in rows),actual_original_kernel_replacements=0,live_scheduler_calls=0,deployment=False)
    return (json.dumps(d,sort_keys=True,indent=2)+'\n').encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--target-map',type=Path,default=MAP);p.add_argument('--check',action='store_true');a=p.parse_args();d=generate(a.target_map)
    if a.check:assert d==OUT.read_bytes()
    else:OUT.parent.mkdir(parents=True,exist_ok=True);OUT.write_bytes(d)
    print('PASS: 10 test-only exact evidence rows; zero replacements.')
if __name__=='__main__':main()
