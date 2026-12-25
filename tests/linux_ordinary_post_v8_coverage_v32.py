#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed bound-two anonymous CP932 table-fed mapping projection; frozen actual186 retained."""
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
import linux_ordinary_post_v8_coverage_v21 as helpers
import argparse,json,tempfile,shutil,os
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v31.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v32.json'
def generate(swab,comp,crc16,crc32le,crc32extra):
    assert sha(PREVIOUS.read_bytes())=='b99448d06ac9e188f109dab217c3e66d5dda69eb92c2a5e554e540e4800295c4';base=json.loads(PREVIOUS.read_text())
    assert sha(comp.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    selected={r['module']:r for r in base['selected_modules']};additional={};alts=list(base['additional_mutually_exclusive_variants'])
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        p=ROOT/'validation/native-linux-nls-cp932-table2-values-v1-20261224/report.json';r=json.loads(p.read_text());name='linux_nls_cp932_table2_values_v1'
        selected[name]=helpers.inspect(comp,d,name,(ROOT/'src'/(name+'.hepta')).read_bytes(),r['source_sha256'],r['object_sha256'],0)
        additional[name]=dict(receipt=str(p.relative_to(ROOT)),sha256=sha(p.read_bytes()),scope=r['scope'],status=r['status'],host_fixed_table_identity=r['table_identity'],not_native_object_replacement=True)
    syms={};edges=[]
    for name,r in selected.items():
        for e in r['exports']:assert e not in syms;syms[e]=name
        edges.extend((name,e) for e in r['recorded_relocations'])
    local=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    for r in base['external_provider_modules']:
        for e in r['exports']:assert e not in syms;syms[e]=r['module']
    assert all(e in syms for _,e in edges);assert (len(selected),local,len(syms),len(edges),len(new))==(185,632,642,347,623)
    q=dict(base);q.update(schema='heptakernel.ordinary-lib-post-v8-inventory.v32',scope='Static 185 selected local ordinary modules plus four exact external providers. Frozen actual186 independent. Two new explicitly scoped fixed-bound-two CP932 table-fed value exports with exact original functions and host-generated immutable table identity, no static original OBJECT replacement/authentication/registry/filesystem. Prior finite other-bound callbacks remain distinct, no new original function coverage. No full189 actual aggregate or real kernel/production.',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),selected_modules=sorted(selected.values(),key=lambda r:r['module']),modules=len(selected),unique_symbols=local,combined_graph_modules=len(selected)+len(base['external_provider_modules']),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),new_ordinary_this_line=len(new),added_local_exact_graph_receipts=additional,additional_mutually_exclusive_variants=alts,previous_actual_186_graph='validation/native-linux-ordinary-post-v8-link-smoke-v13-20261224/report.json',actual_189_aggregate='NOT_RUN',cp932_table2_new_scoped_exports_not_original_static_object_replacement=True)
    return q
def main():
    p=argparse.ArgumentParser()
    for n in ('swab-source','compiler','crc16','crc32le','crc32extra'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source,a.compiler,a.crc16,a.crc32le,a.crc32extra),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
