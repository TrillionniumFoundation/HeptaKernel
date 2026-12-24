#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary supplied native composition evidence index. No new runtime test."""
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MAP=ROOT/'compatibility/native-linux-sched-post-v10-extension5-targets-v1.tsv'
OUT=ROOT/'validation/native-linux-sched-post-v10-extension5-20261224/ledger.json'
BASE=ROOT/'validation/native-linux-sched-post-v10-extension4-20261224/ledger.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def ident(p):
    v=(ROOT/p).read_bytes();return dict(path=str(p),sha256=sha(v),git_blob=blob(v))
def generate(m):
    assert json.loads(BASE.read_text())['rows_count']==10
    rows=[];seen=set();modules=set()
    for line in m.read_text().splitlines():
        if line.startswith('#'):continue
        n,t,k=line.split('\t');assert n not in seen and t not in modules;seen.add(n);modules.add(t)
        rp=Path('validation/native-linux-sched-'+n+'-20261224/receipt.json');r=json.loads((ROOT/rp).read_text())
        assert r['status']=='PASS' and r['compiler_sha256']==PIN and r['full_upstream_verified'] is True and r['deployment'] is False and r['live_scheduler_calls']==0 and k in ('original','original_numeric_libc_format')
        assert r['native_cold_objects_identical'] is True and r['linked_shared_cold_identical'] is True
        source=ident(Path('src')/('linux_sched_'+t+'.hepta'))
        assert source['sha256']==r['source_sha256']
        keys=[x for x in r if x.endswith('refusals') and x!='missing_provider_link_refusals'];assert len(keys)==1
        reloc=r.get('typed_relocations',r.get('shared_loop_typed_relocations'));assert reloc>0
        rows.append(dict(name=n,reference_class=k,receipt=ident(rp),test=ident(Path('tests')/('test_linux_sched_'+t+'_native.py')),source=source,native_object_sha256=r['native_object_sha256'],
          comparison_cases=r['comparison_cases'],typed_relocations=reloc,guarded_domain_or_shape_refusals=r[keys[0]],missing_provider_link_refusals=r['missing_provider_link_refusals']))
    assert len(rows)==15
    def total(k):return sum(r[k] for r in rows)
    d=dict(status='PASS',scope='15 actual linked ordinary supplied-value candidate modules, historical receipt sum overlaps; not new replay, unique coverage, original kernel replacement or deployment',rows=rows,rows_count=15,new_hia_sources=0,historical_native_candidate_modules=15,previous_ledger_sha256=sha(BASE.read_bytes()),target_map_sha256=sha(m.read_bytes()),comparison_case_sum=total('comparison_cases'),
      pinned_original_c_function_or_sequence=sum(r['comparison_cases'] for r in rows if r['reference_class']=='original'),original_numeric_c_plus_libc_format=sum(r['comparison_cases'] for r in rows if r['reference_class']=='original_numeric_libc_format'),
      typed_relocations_sum_not_unique=total('typed_relocations'),guarded_domain_or_shape_refusals_separate=total('guarded_domain_or_shape_refusals'),missing_provider_link_refusals_separate=total('missing_provider_link_refusals'),actual_original_kernel_replacements=0,live_scheduler_calls=0,deployment=False)
    return (json.dumps(d,sort_keys=True,indent=2)+'\n').encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--target-map',type=Path,default=MAP);p.add_argument('--check',action='store_true');a=p.parse_args();d=generate(a.target_map)
    if a.check:assert d==OUT.read_bytes()
    else:OUT.parent.mkdir(parents=True,exist_ok=True);OUT.write_bytes(d)
    print('PASS: 15 exact linked supplied-value candidate receipts; zero replacements.')
if __name__=='__main__':main()
