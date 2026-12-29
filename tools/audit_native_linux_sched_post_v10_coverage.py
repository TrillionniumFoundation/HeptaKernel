#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small immutable post-V10 copied-value evidence index; no replay or coverage claim."""
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MAP=ROOT/'compatibility/native-linux-sched-post-v10-targets-v1.tsv'
OUT=ROOT/'validation/native-linux-sched-post-v10-coverage-v1-20261224/ledger.json'
BASE=ROOT/'validation/native-linux-sched-function-coverage-v1-20261224/ledger.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(data):return hashlib.sha256(data).hexdigest()
def blob(data):return hashlib.sha1(('blob %d\0'%len(data)).encode()+data).hexdigest()
def generate(m):
    base=json.loads(BASE.read_text());assert base['status']=='PASS' and base['tranches']==61
    rows=[];seen=set()
    for line in m.read_text().splitlines():
        if line.startswith('#'):continue
        name,source,kind,targets,note=line.split('\t');assert name not in seen;seen.add(name)
        assert kind in ('copied_abi','typed_scalar','typed_extraction','typed_import')
        assert all(re.fullmatch(r'[\w/.-]+::\w+(?:#[\w.-]+)?',t) for t in targets.split(';'))
        p=ROOT/'validation'/('native-linux-sched-'+name+'-20261224')/'receipt.json'
        raw=p.read_bytes();r=json.loads(raw)
        assert r['status']=='PASS' and r['full_upstream_verified'] is True and r['deployment'] is False and r['live_scheduler_calls']==0
        s=ROOT/'src'/source;data=s.read_bytes();assert r['source_sha256']==sha(data) and r['compiler_sha256']==PIN
        typed=r.get('typed_relocations',0);assert (typed>0)==(kind=='typed_import')
        total=r['comparison_cases'];valid=r.get('valid_original_c_cases',r.get('defined_c_cases',total));assert 0<valid<=total
        v1_repeat=name=='psi-avgs-v2'
        if v1_repeat:
            original=json.loads((ROOT/'validation/native-linux-sched-psi-avgs-v1-20261224/receipt.json').read_text())
            assert r['historical_v1_transcript_byte_equivalent'] is True and r['transcript_sha256']==original['transcript_sha256']
            assert total==original['comparison_cases']
        rows.append({'name':name,'kind':kind,'source':str(s.relative_to(ROOT)),'source_sha256':sha(data),'source_git_blob':blob(data),
                     'receipt':str(p.relative_to(ROOT)),'receipt_sha256':sha(raw),'receipt_git_blob':blob(raw),
                     'comparison_cases':total,'defined_c_cases_in_comparison_sum':valid,
                     'domain_refusals_in_comparison_sum':total-valid,'typed_relocations':typed,
                     'transitive_typed_relocations':r.get('transitive_typed_relocations',0),
                     'exact_historical_v1_corpus_repeat':v1_repeat})
    assert len(rows)==17
    row_sum=sum(r['comparison_cases'] for r in rows)
    result={'status':'PASS','scope':'post-V10 copied scalar/typed import evidence index only; manual original target map; not whole kernel coverage',
      'v10_ledger_sha256':sha(BASE.read_bytes()),'v10_tranches':base['tranches'],'v10_receipt_case_sum':base['comparison_cases_sum'],
      'post_v10_target_map_sha256':sha(m.read_bytes()),'post_v10_tranches':len(rows),'post_v10_receipt_case_sum':row_sum,
      'post_v10_defined_c_case_sum':sum(r['defined_c_cases_in_comparison_sum'] for r in rows),
      'post_v10_domain_refusals_in_case_sum':sum(r['domain_refusals_in_comparison_sum'] for r in rows),
      'post_v10_exact_v1_repeat_case_sum':sum(r['comparison_cases'] for r in rows if r['exact_historical_v1_corpus_repeat']),
      'post_v10_typed_import_rows':sum(r['kind']=='typed_import' for r in rows),
      'post_v10_typed_scalar_or_extraction_rows':sum(r['kind'] in ('typed_scalar','typed_extraction') for r in rows),
      'actual_original_kernel_replacements':0,'live_scheduler_calls':0,'deployment':False,'rows':rows}
    assert row_sum==124980
    return (json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--target-map',type=Path,default=MAP);p.add_argument('--check',action='store_true')
    a=p.parse_args();d=generate(a.target_map)
    if a.check:assert d==OUT.read_bytes(),'ledger changed'
    else:OUT.parent.mkdir(parents=True,exist_ok=True);OUT.write_bytes(d)
    print('PASS: 17 post-V10 indexed entries, no actual replacements.')
if __name__=='__main__':main()
