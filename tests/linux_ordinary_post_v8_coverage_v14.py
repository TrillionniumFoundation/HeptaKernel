#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static ordinary selected candidate inventory; mutually exclusive alternatives separate."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v13 as prior
import argparse,json,re
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v13.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};receipts={};locks={}
    for profile in ('printf-spec-values','printf-skip-atoi-values','printf-format-decode-values'):
        p=ROOT/'compatibility'/f'native-linux-{profile}-v1-linux-source-lock.json';l=json.loads(p.read_text());locks[p.name]=sha(p.read_bytes());rp=ROOT/'validation'/f'native-linux-{profile}-v1-20261224'/'report.json';r=json.loads(rp.read_text());assert r['status'].startswith('PASS') and r['production_symbols_replaced']==0 and r['graph']['modules']==l['native_modules']
        for m in l['native_modules']:
            n=dict(module=m['module'],source_sha256=m['source_sha256'],object_sha256=m['object_sha256'],exports=m['exports'],imports=m['imports'],recorded_relocations=m['import_relocations'])
            if n['module'] in selected:assert selected[n['module']]==n
            else:selected[n['module']]=n
        receipts[profile]=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'],original_C_comparisons=r['original_C_comparisons'])
    rp=ROOT/'validation/native-linux-min-heap-s32-values-v1-20261224/report.json';r=json.loads(rp.read_text());assert r['native']['double_compile_exact'] and r['native']['relocations']==0 and r['full_linux']=='HOLD';n='linux_min_heap_s32_values_v1';assert n not in selected
    selected[n]=dict(module=n,source_sha256=r['source_sha256'],object_sha256=r['native']['object_sha256'],exports=sorted(x['name'] for x in r['native']['abi']),imports=[],recorded_relocations=[])
    receipts['min-heap-s32-values']=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'],original_C_comparisons=r['original_C_body_calls']+r['original_C_additional_calls'],original_KUnit_runtime=r['stock_KUnit'])
    syms={};edges=[]
    for name,rec in selected.items():
        raw=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==rec['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(rec['exports'])
        for sym in rec['exports']:assert sym not in syms;syms[sym]=name
        for dst in rec['recorded_relocations']:edges.append((name,dst))
    assert all(dst in syms for _,dst in edges);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    assert (len(selected),len(syms),len(edges),len(new))==(137,552,277,543),(len(selected),len(syms),len(edges),len(new))
    altp=ROOT/'validation/native-linux-priority-arrays-stack-alt-v1-20261224/report.json';a=json.loads(altp.read_text());alts=[]
    for key,provider,alternative in [('sort','linux_sort_s32_values_v1','linux_sort_s32_stack_alt_v1'),('heap','linux_min_heap_s32_values_v1','linux_min_heap_s32_stack_alt_v1')]:
        src=(ROOT/'src'/(alternative+'.hepta')).read_bytes();pin=a['new_sources_and_objects'][key];assert sha(src)==pin[0];exports=sorted(re.search(rb'^exports\((.*?)\)',src,re.M).group(1).decode().split(','));assert exports==sorted(selected[provider]['exports'])
        alts.append(dict(module=alternative,alternative_to=provider,same_exports=exports,source_sha256=pin[0],object_sha256=pin[1],receipt=str(altp.relative_to(ROOT)),receipt_sha256=sha(altp.read_bytes()),select_one_provider_only=True,excluded_from_unique_and_selected_counts=True))
    sp=ROOT/'validation/native-linux-priority-arrays-stack-v1-20261224/report.json'
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v14',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),linux_revision=base['linux_revision'],scope='static 137 selected ordinary native modules; two new mutually exclusive stack-qualified priority-array variants separately recorded. No new all-selected aggregate, stock KUnit, production or full Linux.',selected_modules=sorted(selected.values(),key=lambda x:x['module']),new_ordinary_this_line=len(new),existing_main=base['existing_main'],cross_pr_math_provider_excluded_from_new_count=base['cross_pr_math_provider_excluded_from_new_count'],unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,actual_123_link=base['actual_123_link'],actual_123_link_sha256=base['actual_123_link_sha256'],added_local_exact_graph_receipts=receipts,added_source_lock_sha256=locks,priority_arrays_baseline_stack_receipt=dict(path=str(sp.relative_to(ROOT)),sha256=sha(sp.read_bytes()),preserve_original_conservative_HOLD=True),additional_mutually_exclusive_variants=alts,complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',stock_KUnit_runtime='NOT_RUN',nls_complex_full_mapping_HOLD=base['nls_complex_full_mapping_HOLD'],nls_actual_registry_module_init_and_exit='HOLD',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
