#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static latest ordinary graph with KUnit-shape and provenance receipt bindings."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v11 as prior
import argparse,json,re
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v11.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v12.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};receipts={};locks={}
    for profile in ('sized-strscpy-early-nul','strends-values','string-array-values'):
        p=ROOT/'compatibility'/f'native-linux-{profile}-v1-linux-source-lock.json';l=json.loads(p.read_text());locks[p.name]=sha(p.read_bytes());rp=ROOT/'validation'/f'native-linux-{profile}-v1-20261224'/'report.json';r=json.loads(rp.read_text());assert r['status']=='PASS' and r['production_symbols_replaced']==0 and r['graph']['modules']==l['native_modules']
        for m in l['native_modules']:
            n=dict(module=m['module'],source_sha256=m['source_sha256'],object_sha256=m['object_sha256'],exports=m['exports'],imports=m['imports'],recorded_relocations=m['import_relocations'])
            if n['module'] in selected:assert selected[n['module']]==n
            else:selected[n['module']]=n
        receipts[profile]=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'],original_C_comparisons=r['original_C_comparisons'],original_KUnit_runtime=r['original_KUnit_runtime'])
    syms={};edges=[]
    for name,r in selected.items():
        raw=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==r['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(r['exports'])
        for sym in r['exports']:assert sym not in syms;syms[sym]=name
        for dst in r['recorded_relocations']:edges.append((name,dst))
    assert all(dst in syms for _,dst in edges)
    new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    assert (len(selected),len(syms),len(edges),len(new))==(130,536,261,527),(len(selected),len(syms),len(edges),len(new))
    evidence={}
    for name in ('native-linux-string-kunit-shape-coverage-v1.json','native-linux-string-helpers-kunit-shape-coverage-v1.json','native-linux-reference-provenance-v2.json'):
        p=ROOT/'compatibility'/name;evidence[name]=sha(p.read_bytes())
    for profile in ('base64-kunit','glob-kunit'):
        p=ROOT/'validation'/f'native-linux-{profile}-v1-20261224'/'report.json';evidence[str(p.relative_to(ROOT))]=sha(p.read_bytes())
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v12',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),linux_revision=base['linux_revision'],scope='static all selected 130 ordinary modules and explicit existing host operation-shape receipts; actual 123-object historical graph remains only aggregate. No stock KUnit, full multibyte mapping, production, or Linux rewrite claim.',selected_modules=sorted(selected.values(),key=lambda x:x['module']),new_ordinary_this_line=len(new),existing_main=base['existing_main'],cross_pr_math_provider_excluded_from_new_count=base['cross_pr_math_provider_excluded_from_new_count'],unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,actual_123_link=base['actual_123_link'],actual_123_link_sha256=base['actual_123_link_sha256'],added_local_exact_graph_receipts=receipts,added_source_lock_sha256=locks,linked_upstream_shape_and_provenance_receipts_sha256=evidence,full_string_suite_original_host_shape_cases=24,full_string_suite_benchmarks_HOLD=4,full_string_helpers_suite_original_host_shape_cases=4,nls_complex_full_mapping_HOLD=base['nls_complex_full_mapping_HOLD'],nls_actual_registry_module_init_and_exit='HOLD',complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',stock_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
