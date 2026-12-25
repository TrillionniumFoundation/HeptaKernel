#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three exact ordinary inline wrapper aliases; frozen actual186 retained; old strstrip actual failure preserved."""
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
import linux_ordinary_post_v8_coverage_v21 as helpers
import argparse,json,tempfile,shutil,os
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v28.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v29.json'
def generate(swab,comp,crc16,crc32le,crc32extra):
    assert sha(PREVIOUS.read_bytes())=='fb5fee9c558b75fcd83ef8e830b4aaa50dc2a68b11ec9a97749f080eccb05d49';base=json.loads(PREVIOUS.read_text())
    assert sha(comp.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    selected={r['module']:r for r in base['selected_modules']};additional={};alts=list(base['additional_mutually_exclusive_variants'])
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for profile,name,n,file,key in [('string-inline-values-v1','linux_string_inline_values_v1',4,'report.json','')]:
            p=ROOT/'validation'/('native-linux-'+profile+'-20261224')/file;r=json.loads(p.read_text());assert name not in selected and r['status'] in ('PASS','PASS_VALUE_SCOPE')
            selected[name]=helpers.inspect(comp,d,name,(ROOT/'src'/(name+'.hepta')).read_bytes(),r[key+'source_sha256'],r[key+'object_sha256'],n)
            additional[name]=dict(receipt=str(p.relative_to(ROOT)),sha256=sha(p.read_bytes()),scope=r['scope'],status=r['status'])
        p=ROOT/'validation/native-linux-string-inline-stack-alt-v1-20261224/report.json';r=json.loads(p.read_text());name='linux_string_inline_stack_alt_v1';old='linux_string_inline_values_v1'
        a=helpers.inspect(comp,d,name,(ROOT/'src'/(name+'.hepta')).read_bytes(),r['source_sha256'],r['object_sha256'],3);assert a['exports']==selected[old]['exports']
        alts.append(dict(module=name,alternative_to=old,same_exports=a['exports'],source_sha256=a['source_sha256'],object_sha256=a['object_sha256'],receipt=str(p.relative_to(ROOT)),receipt_sha256=sha(p.read_bytes()),select_one_provider_only=True,excluded_from_unique_and_selected_counts=True,actual_guard_pass=True,strict_graph_hold=True))
    syms={};edges=[]
    for name,r in selected.items():
        for e in r['exports']:assert e not in syms;syms[e]=name
        edges.extend((name,e) for e in r['recorded_relocations'])
    local=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    for r in base['external_provider_modules']:
        for e in r['exports']:assert e not in syms;syms[e]=r['module']
    assert all(e in syms for _,e in edges);assert (len(selected),local,len(syms),len(edges),len(new))==(183,629,639,345,620)
    q=dict(base);q.update(schema='heptakernel.ordinary-lib-post-v8-inventory.v29',scope='Static 183 selected local ordinary value modules plus four exact external providers. Frozen actual186 retained. Three new exact original inline wrappers, not new basic algorithms, one object (typed mem_is_zero, caller word fill, literal strip). Original typed actual strstrip stack FAILURE and whole strict decoder HOLD. Mutually exclusive alternative actual guard PASS but same whole strict decoder HOLD. No full187 actual aggregate, no actual memory region, security erase, pointer state, system or kernel.',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),selected_modules=sorted(selected.values(),key=lambda r:r['module']),modules=len(selected),unique_symbols=local,combined_graph_modules=len(selected)+len(base['external_provider_modules']),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),new_ordinary_this_line=len(new),added_local_exact_graph_receipts=additional,additional_mutually_exclusive_variants=alts,previous_actual_186_graph='validation/native-linux-ordinary-post-v8-link-smoke-v13-20261224/report.json',actual_187_aggregate='NOT_RUN',old_typed_actual_strstrip_failure_preserved=True,three_alias_exports_not_new_basic_algorithm=True)
    return q
def main():
    p=argparse.ArgumentParser()
    for n in ('swab-source','compiler','crc16','crc32le','crc32extra'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source,a.compiler,a.crc16,a.crc32le,a.crc32extra),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
