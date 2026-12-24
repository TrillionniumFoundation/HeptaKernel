#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record distinct early-stop ordinary candidates and actual old-checked gaps."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v10 as prior
import argparse,json,re
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v11.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};receipts={};locks={}
    for profile in ('count-argc-values','strnlen-early-nul','string-compare-early-stop','string-search-early-stop'):
        p=ROOT/'compatibility'/f'native-linux-{profile}-v1-linux-source-lock.json';l=json.loads(p.read_text());locks[p.name]=sha(p.read_bytes())
        rp=ROOT/'validation'/f'native-linux-{profile}-v1-20261224'/'report.json';r=json.loads(rp.read_text());assert r['status']=='PASS' and r['production_symbols_replaced']==0 and r['graph']['modules']==l['native_modules']
        for m in l['native_modules']:
            n=dict(module=m['module'],source_sha256=m['source_sha256'],object_sha256=m['object_sha256'],exports=m['exports'],imports=m['imports'],recorded_relocations=m['import_relocations'])
            if n['module'] in selected:assert selected[n['module']]==n
            else:selected[n['module']]=n
        receipts[profile]=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'],original_C_comparisons=r['original_C_comparisons'],counts=r.get('counts'),original_KUnit_runtime=r.get('original_KUnit_runtime','NOT_APPLICABLE'))
    syms={};edges=[]
    for name,r in selected.items():
        raw=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==r['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(r['exports'])
        for sym in r['exports']:assert sym not in syms;syms[sym]=name
        for dst in r['recorded_relocations']:edges.append((name,dst))
    assert all(dst in syms for _,dst in edges)
    new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    assert (len(selected),len(syms),len(edges),len(new))==(127,529,255,520),(len(selected),len(syms),len(edges),len(new))
    a=receipts['strnlen-early-nul']['counts'];b=receipts['string-compare-early-stop']['counts'];c=receipts['string-search-early-stop']['counts']
    assert (a['kunit_shaped_valid'],a['kunit_old_checked_extent_gap'])==(12336,1290)
    assert (sum(x['kunit_shape'] for x in b.values()),sum(x['kunit_old_gap'] for x in b.values()))==(22,1)
    assert (sum(x['kunit_shape'] for x in c.values()),sum(x['kunit_old_gap'] for x in c.values()))==(186,0)
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v11',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),linux_revision=base['linux_revision'],scope='static 127 selected modules including distinct ordinary new early-stop supplied-view interfaces; old checked symbols preserved; no stock KUnit runtime, production acceptance, complete multibyte mapping, or actual Linux integration',selected_modules=sorted(selected.values(),key=lambda x:x['module']),new_ordinary_this_line=len(new),existing_main=base['existing_main'],cross_pr_math_provider_excluded_from_new_count=base['cross_pr_math_provider_excluded_from_new_count'],unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,actual_123_link='validation/native-linux-ordinary-post-v8-link-smoke-v6-20261224/report.json',actual_123_link_sha256=sha((ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v6-20261224/report.json').read_bytes()),added_local_exact_graph_receipts=receipts,added_source_lock_sha256=locks,early_stop_kunit_host_shape_rows=12336+22+186,early_stop_kunit_host_shape_old_checked_gaps=1290+1,early_stop_original_KUnit_runtime='NOT_RUN',old_checked_symbols_unchanged=True,nls_complex_full_mapping_HOLD=base['nls_complex_full_mapping_HOLD'],nls_actual_registry_module_init_and_exit='HOLD',complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
