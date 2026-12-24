#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static latest bounded ordinary prefix/packing candidates; actual 137 selection frozen."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v14 as prior
import argparse,json,re
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v15.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};receipts={};locks={}
    profile='kmp-prefix-values';p=ROOT/'compatibility'/f'native-linux-{profile}-v1-linux-source-lock.json';l=json.loads(p.read_text());locks[p.name]=sha(p.read_bytes());rp=ROOT/'validation'/f'native-linux-{profile}-v1-20261224'/'report.json';r=json.loads(rp.read_text());assert r['status']=='PASS' and r['production_symbols_replaced']==0 and r['graph']['modules']==l['native_modules']
    for m in l['native_modules']:
        n=dict(module=m['module'],source_sha256=m['source_sha256'],object_sha256=m['object_sha256'],exports=m['exports'],imports=m['imports'],recorded_relocations=m['import_relocations'])
        if n['module'] in selected:assert selected[n['module']]==n
        else:selected[n['module']]=n
    receipts[profile]=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'],original_C_comparisons=r['original_C_comparisons'],prefix_entries=r['prefix_entries'])
    rp=ROOT/'validation/native-linux-packing-u64-values-v1-20261224/report.json';r=json.loads(rp.read_text());assert r['native']['double_compile_exact'] and r['native']['relocations']==0 and r['full_linux']=='HOLD';n='linux_packing_u64_values_v1';assert n not in selected
    selected[n]=dict(module=n,source_sha256=r['source_sha256'],object_sha256=r['native']['object_sha256'],exports=sorted(x['name'] for x in r['native']['abi']),imports=[],recorded_relocations=[])
    receipts['packing-u64-values']=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'],defined_original_C_pack_unpack_calls=r['defined_original_C_pack_unpack_calls'],original_KUnit_runtime=r['stock_KUnit'])
    syms={};edges=[]
    for name,rec in selected.items():
        raw=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==rec['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(rec['exports'])
        for sym in rec['exports']:assert sym not in syms;syms[sym]=name
        for dst in rec['recorded_relocations']:edges.append((name,dst))
    assert all(dst in syms for _,dst in edges);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    assert (len(selected),len(syms),len(edges),len(new))==(139,555,280,546),(len(selected),len(syms),len(edges),len(new))
    ap=ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v7-20261224/report.json';a=json.loads(ap.read_text());assert a['status']=='PASS' and a['inventory_sha256']==sha(PREVIOUS.read_bytes()) and a['unique_exports']==552 and a['recorded_typed_relocations']==277
    assert {r['module']:r['object_sha256'] for r in a['objects']}=={r['module']:r['object_sha256'] for r in base['selected_modules']}
    lp=ROOT/'validation/native-linux-printf-literal-fields-link-v1-20261224/report.json'
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v15',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),linux_revision=base['linux_revision'],scope='static 139 selected ordinary native modules; actual 137 frozen, two new local independent candidates verified only in own graphs; mutually exclusive earlier alternatives separately retained. No all-139 complete aggregate, stock KUnit, production or full Linux.',selected_modules=sorted(selected.values(),key=lambda x:x['module']),new_ordinary_this_line=len(new),existing_main=base['existing_main'],cross_pr_math_provider_excluded_from_new_count=base['cross_pr_math_provider_excluded_from_new_count'],unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,actual_137_link=str(ap.relative_to(ROOT)),actual_137_link_sha256=sha(ap.read_bytes()),actual_123_link=base['actual_123_link'],actual_123_link_sha256=base['actual_123_link_sha256'],added_local_exact_graph_receipts=receipts,added_source_lock_sha256=locks,local_literal_fields_composition_receipt=dict(path=str(lp.relative_to(ROOT)),sha256=sha(lp.read_bytes())),additional_mutually_exclusive_variants=base['additional_mutually_exclusive_variants'],complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',stock_KUnit_runtime='NOT_RUN',nls_complex_full_mapping_HOLD=base['nls_complex_full_mapping_HOLD'],nls_actual_registry_module_init_and_exit='HOLD',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
