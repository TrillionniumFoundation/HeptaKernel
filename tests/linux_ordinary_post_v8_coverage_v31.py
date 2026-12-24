#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two mutually exclusive sequential NUL scan alternatives; no new exports or original coverage."""
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
import linux_ordinary_post_v8_coverage_v21 as helpers
import argparse,json,tempfile,shutil,os
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v30.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v31.json'
def generate(swab,comp,crc16,crc32le,crc32extra):
    assert sha(PREVIOUS.read_bytes())=='ab8a68cb5400cc989758f34e520890f6b33a23663658cc6e6aafbc15778e7c5d';base=json.loads(PREVIOUS.read_text())
    assert sha(comp.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    selected={r['module']:r for r in base['selected_modules']};additional={};alts=list(base['additional_mutually_exclusive_variants'])
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        p=ROOT/'validation/native-linux-string-nul-scan-unrolled-v1-20261224/report.json';r=json.loads(p.read_text())
        assert len(r['source_objects'])==2
        for (name,s,o,*rest),old in zip(r['source_objects'],('linux_string_v1','linux_string_cstr_v1')):
            a=helpers.inspect(comp,d,name,(ROOT/'src'/(name+'.hepta')).read_bytes(),s,o,0);assert a['exports']==selected[old]['exports']
            alts.append(dict(module=name,alternative_to=old,same_exports=a['exports'],source_sha256=a['source_sha256'],object_sha256=a['object_sha256'],receipt=str(p.relative_to(ROOT)),receipt_sha256=sha(p.read_bytes()),select_one_provider_only=True,excluded_from_unique_and_selected_counts=True,actual_guard_pass=True,strict_graph_pass=True,host_cost_improvement_vs_old_but_slower_than_C=True))
    syms={};edges=[]
    for name,r in selected.items():
        for e in r['exports']:assert e not in syms;syms[e]=name
        edges.extend((name,e) for e in r['recorded_relocations'])
    local=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    for r in base['external_provider_modules']:
        for e in r['exports']:assert e not in syms;syms[e]=r['module']
    assert all(e in syms for _,e in edges);assert (len(selected),local,len(syms),len(edges),len(new))==(184,630,640,347,621)
    q=dict(base);q.update(schema='heptakernel.ordinary-lib-post-v8-inventory.v31',scope='Static unchanged 184 selected local ordinary modules plus four externally pinned providers; two additional mutually exclusive same-ABI NUL scan alternatives with original semantic and strict-stack PASS and actual host cost improved but materially slower than generic C. No new original function or unique export count. Frozen actual186 remains separate; no full188 actual graph, no real kernel or production.',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),selected_modules=sorted(selected.values(),key=lambda r:r['module']),modules=len(selected),unique_symbols=local,combined_graph_modules=len(selected)+len(base['external_provider_modules']),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),new_ordinary_this_line=len(new),added_local_exact_graph_receipts=additional,additional_mutually_exclusive_variants=alts,previous_actual_186_graph='validation/native-linux-ordinary-post-v8-link-smoke-v13-20261224/report.json',actual_188_aggregate='NOT_RUN',nul_scan_cost_receipt='validation/native-linux-string-nul-scan-unrolled-cost-v1-20261224/report.json')
    return q
def main():
    p=argparse.ArgumentParser()
    for n in ('swab-source','compiler','crc16','crc32le','crc32extra'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source,a.compiler,a.crc16,a.crc32le,a.crc32extra),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
