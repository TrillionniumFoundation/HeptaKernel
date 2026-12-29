#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Immutable mixed-reference ordinary supplied-value evidence, no new runtime replay."""
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];MAP=ROOT/'compatibility/native-linux-sched-post-v10-extension6-targets-v1.tsv'
OUT=ROOT/'validation/native-linux-sched-post-v10-extension6-20261224/ledger.json';BASE=ROOT/'validation/native-linux-sched-post-v10-extension5-20261224/ledger.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def ident(p):
    v=(ROOT/p).read_bytes();return dict(path=str(p),sha256=sha(v),git_blob=blob(v))
def generate(m):
    assert json.loads(BASE.read_text())['rows_count']==15
    rows=[];seen=set();modules=set()
    for line in m.read_text().splitlines():
        if line.startswith('#'):continue
        n,t,k,x=line.split('\t');assert n not in seen and t not in modules;seen.add(n);modules.add(t)
        rp=Path('validation/native-linux-sched-'+n+'-20261224/receipt.json');r=json.loads((ROOT/rp).read_text())
        assert r['status']=='PASS' and r['compiler_sha256']==PIN and r['deployment'] is False and r['live_scheduler_calls']==0 and r['native_cold_objects_identical'] is True and r['linked_shared_cold_identical'] is True
        if k in ('derived_capacity_model','derived_exact_convenience'):assert r['locked_original_decimal_source'] is True and r['full_upstream_verified'] is False
        else:assert r['full_upstream_verified'] is True
        source=ident(Path('src')/('linux_sched_'+t+'.hepta'));assert source['sha256']==r['source_sha256']
        extra=None
        if x!='-':
            assert x not in modules;modules.add(x);extra=ident(Path('src')/('linux_sched_'+x+'.hepta'));ex=r['provider_identities']['linux_sched_'+x];assert extra['sha256']==ex['source'];extra['object_sha256']=ex['object']
        guards=sum(r[v] for v in ('domain_shape_refusals','domain_shape_literal_refusals','guarded_domain_shape_refusals','invalid_shape_or_label_refusals','invalid_shape_or_domain_refusals','direct_literal_refusals','standalone_helper_refusals') if v in r)
        missing=r.get('missing_provider_link_refusals',r.get('missing_provider_refusals',0))
        counts={}
        if k=='original':counts['pinned_original_c_sequence']=r['comparison_cases']
        elif k=='derived_capacity_model':counts['derived_capacity_model_native']=r['comparison_cases'];counts['original_c_capacity_comparisons_separate']=r['original_c_capacity_comparisons']
        elif k=='derived_exact_convenience':counts['derived_exact_convenience_comparisons']=r['comparison_cases']
        elif k=='derived_capacity_original':counts['derived_capacity_original_c_native']=r['comparison_cases']
        elif k=='mixed_libc':
            counts['direct_libc_format']=r['direct_format_cases'];counts['original_numeric_c_plus_libc_format']=r['original_numeric_plus_libc_format_cases'];assert sum(counts.values())==r['comparison_cases']
        elif k=='numeric_libc':counts['original_numeric_c_plus_libc_format']=r['comparison_cases']
        elif k=='i386_numeric_host_libc':
            assert 'HOLD' in r['physical_i386_hia'];counts['actual_i386_numeric_c_host_libc_format']=r['comparison_cases'];counts['i386_math_rows_separate']=r.get('original_math_rows',0)
        else:raise ValueError(k)
        if 'standalone_helper_comparisons' in r:counts['standalone_helper_repeated_separate']=r['standalone_helper_comparisons']
        rows.append(dict(name=n,reference_class=k,receipt=ident(rp),test=ident(Path('tests')/('test_linux_sched_'+t+'_native.py')),source=source,extra_source=extra,native_object_sha256=r['native_object_sha256'],counts=counts,guarded_refusals_separate=guards,missing_provider_link_refusals_separate=missing))
    assert len(rows)==14 and len(modules)==17
    benchmark=[]
    for folder,filename,script in [('numeric-label-renderer-benchmark-v1','run-1024.json','numeric_label_renderer_benchmark_v1'),('numeric-label-renderer-benchmark-v1','run-4096.json','numeric_label_renderer_benchmark_v1'),('meminfo-category-summary-v3','benchmark-3way.json','numeric_label_renderer_benchmark_v2')]:
        rp=Path('validation/native-linux-sched-'+folder+'-20261224')/filename;r=json.loads((ROOT/rp).read_text());assert r['status']=='PASS' and r['compiler_sha256']==PIN and r['deployment'] is False and r['live_scheduler_calls']==0 and len(r['cells'])==9
        benchmark.append(dict(receipt=ident(rp),test=ident(Path('tests')/('test_linux_sched_'+script+'.py')),rows=r['rows'],cells=len(r['cells']),rounds=r['rounds'],iterations=r['iterations_per_round'],output_checks_not_coverage=r['output_checks']))
    totals={}
    for row in rows:
        for k,v in row['counts'].items():totals[k]=totals.get(k,0)+v
    d=dict(status='PASS',scope='14 historical ordinary supplied-value reference rows, 17 candidate source modules, benchmark evidence separate; overlapping historical cases not unique coverage',rows=rows,rows_count=14,historical_candidate_modules=17,new_hia_sources=0,previous_ledger_sha256=sha(BASE.read_bytes()),target_map_sha256=sha(m.read_bytes()),counts_by_reference_class=totals,guarded_refusals_separate=sum(r['guarded_refusals_separate'] for r in rows),missing_provider_link_refusals_separate=sum(r['missing_provider_link_refusals_separate'] for r in rows),benchmark_runs=benchmark,actual_original_kernel_replacements=0,live_scheduler_calls=0,deployment=False)
    return (json.dumps(d,sort_keys=True,indent=2)+'\n').encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--target-map',type=Path,default=MAP);p.add_argument('--check',action='store_true');a=p.parse_args();d=generate(a.target_map)
    if a.check:assert d==OUT.read_bytes()
    else:OUT.parent.mkdir(parents=True,exist_ok=True);OUT.write_bytes(d)
    print('PASS: 14 mixed-reference exact rows; benchmark separate; zero replacements.')
if __name__=='__main__':main()
