#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small extension to frozen post-V10 copied-stat evidence, not a coverage claim."""
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MAP=ROOT/'compatibility/native-linux-sched-post-v10-extension2-targets-v1.tsv'
OUT=ROOT/'validation/native-linux-sched-post-v10-extension2-20261224/ledger.json'
BASE=ROOT/'validation/native-linux-sched-post-v10-coverage-v1-20261224/ledger.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(data):return hashlib.sha256(data).hexdigest()
def blob(data):return hashlib.sha1(('blob %d\0'%len(data)).encode()+data).hexdigest()
def generate(m):
    base=json.loads(BASE.read_text());assert base['status']=='PASS' and base['post_v10_tranches']==17
    rows=[];seen=set()
    for line in m.read_text().splitlines():
        if line.startswith('#'):continue
        name,artifact,kind,targets,note=line.split('\t');assert name not in seen;seen.add(name)
        assert kind in ('copied_abi','typed_extraction','typed_import','test_only_chain','test_only_serial','test_only_invariant')
        assert all(re.fullmatch(r'[\w/.-]+::\w+(?:#[\w.-]+)?',t) for t in targets.split(';'))
        receipt_path=ROOT/'validation'/('native-linux-sched-'+name+'-20261224')/'receipt.json'
        raw=receipt_path.read_bytes();r=json.loads(raw)
        assert r['status']=='PASS' and r['full_upstream_verified'] is True and r['deployment'] is False and r['live_scheduler_calls']==0 and r['compiler_sha256']==PIN
        p=ROOT/artifact;data=p.read_bytes()
        if not kind.startswith('test_only'):
            assert artifact.startswith('src/') and r['source_sha256']==sha(data)
        else:assert artifact.startswith('tests/')
        total=r.get('comparison_cases',r.get('serial_steps'));assert total and total>0
        valid=r.get('valid_original_c_cases',total);assert 0<valid<=total
        exact_repeat=bool(r.get('historical_exact_corpus_repeat',False))
        if exact_repeat:assert r['historical_transcript_byte_equivalent'] is True
        typed=r.get('typed_relocations',0);assert (typed>0)==(kind=='typed_import')
        rows.append(dict(name=name,kind=kind,artifact=artifact,artifact_sha256=sha(data),artifact_git_blob=blob(data),
          receipt=str(receipt_path.relative_to(ROOT)),receipt_sha256=sha(raw),receipt_git_blob=blob(raw),
          case_or_serial_step_count=total,defined_c_comparison_count=valid,domain_refusal_rows_within_count=total-valid,
          exact_historical_corpus_repeat=exact_repeat,typed_relocations=typed,transitive_typed_relocations=r.get('transitive_typed_relocations',0)))
    assert len(rows)==15
    d={'status':'PASS','scope':'15 subsequent independent copied statistical candidate/typed provider/test-only evidence rows; no actual original coverage percentage',
       'target_map_sha256':sha(m.read_bytes()),'previous_post_v10_ledger_sha256':sha(BASE.read_bytes()),
       'tranches':len(rows),'candidate_rows':sum(not r['kind'].startswith('test_only') for r in rows),
       'typed_import_rows':sum(r['kind']=='typed_import' for r in rows),'test_only_rows':sum(r['kind'].startswith('test_only') for r in rows),
       'receipt_case_or_step_sum':sum(r['case_or_serial_step_count'] for r in rows),
       'defined_c_comparison_sum':sum(r['defined_c_comparison_count'] for r in rows),
       'domain_refusal_rows_within_sum':sum(r['domain_refusal_rows_within_count'] for r in rows),
       'exact_historical_repeat_sum':sum(r['case_or_serial_step_count'] for r in rows if r['exact_historical_corpus_repeat']),
       'actual_original_kernel_replacements':0,'live_scheduler_calls':0,'deployment':False,'rows':rows}
    return (json.dumps(d,sort_keys=True,indent=2)+'\n').encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--target-map',type=Path,default=MAP);p.add_argument('--check',action='store_true');a=p.parse_args()
    data=generate(a.target_map)
    if a.check:assert data==OUT.read_bytes(),'ledger drift'
    else:OUT.parent.mkdir(parents=True,exist_ok=True);OUT.write_bytes(data)
    print('PASS: 15 scoped rows, zero actual replacements.')
if __name__=='__main__':main()
