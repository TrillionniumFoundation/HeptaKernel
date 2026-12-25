#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static latest ordinary format and deterministic supplied simulation candidates."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v16 as prior
import argparse,json,re
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v16.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v17.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};receipts={};locks={}
    for profile in ('printf-char-value','hex-literal-ascii-values','calendar-literal-ascii-values'):
        p=ROOT/'compatibility'/f'native-linux-{profile}-v1-linux-source-lock.json';l=json.loads(p.read_text());locks[p.name]=sha(p.read_bytes());rp=ROOT/'validation'/f'native-linux-{profile}-v1-20261224'/'report.json';r=json.loads(rp.read_text());assert r['status']=='PASS' and r['production_symbols_replaced']==0 and r.get('graph',r.get('native_graph'))['modules']==l['native_modules']
        for m in l['native_modules']:
            n=dict(module=m['module'],source_sha256=m['source_sha256'],object_sha256=m['object_sha256'],exports=m['exports'],imports=m['imports'],recorded_relocations=m['import_relocations'])
            if n['module'] in selected:assert selected[n['module']]==n
            else:selected[n['module']]=n
        receipts[profile]=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'])
    rp=ROOT/'validation/native-linux-taus113-supplied-v1-20261224/report.json';r=json.loads(rp.read_text());assert r['status']=='PASS' and r['static_stack']['status']=='PURE_ORDINARY_FIXED_FRAME_ANALYSIS_PASS';n='linux_taus113_supplied_values_v1';assert n not in selected
    selected[n]=dict(module=n,source_sha256=r['source_sha256'],object_sha256=r['object_sha256'],exports=sorted(r['static_stack']['entries']),imports=[],recorded_relocations=[])
    receipts['taus113-supplied']=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'],native_differential_calls=r['native_differential_calls'],original_C_differential_calls=r['original_C_differential_calls'])
    syms={};edges=[]
    for name,rec in selected.items():
        raw=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==rec['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(rec['exports']);assert set(re.findall(r'^import (\w+)\(',raw.decode(),re.M))==set(rec['imports'])
        for sym in rec['exports']:assert sym not in syms;syms[sym]=name
        for dst in rec['recorded_relocations']:edges.append((name,dst))
    assert all(dst in syms for _,dst in edges);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    assert (len(selected),len(syms),len(edges),len(new))==(145,563,292,554),(len(selected),len(syms),len(edges),len(new))
    altp=ROOT/'validation/native-linux-packing-fields-stack-alt-v1-20261224/report.json';alt=json.loads(altp.read_text());alts=list(base['additional_mutually_exclusive_variants'])
    for key,provider,alternative in [('packing','linux_packing_u64_values_v1','linux_packing_u64_stack_alt_v1'),('fields','linux_packed_fields_values_v1','linux_packed_fields_stack_alt_v1')]:
        src=(ROOT/'src'/(alternative+'.hepta')).read_bytes();pin=alt['new_source_object_pins'][key];assert sha(src)==pin[0];exports=sorted(re.search(rb'^exports\((.*?)\)',src,re.M).group(1).decode().split(','));assert exports==sorted(selected[provider]['exports'])
        alts.append(dict(module=alternative,alternative_to=provider,same_exports=exports,source_sha256=pin[0],object_sha256=pin[1],receipt=str(altp.relative_to(ROOT)),receipt_sha256=sha(altp.read_bytes()),select_one_provider_only=True,excluded_from_unique_and_selected_counts=True))
    ap=ROOT/base['actual_137_link'];a=json.loads(ap.read_text());assert sha(ap.read_bytes())==base['actual_137_link_sha256'] and a['unique_exports']==552 and len(a['objects'])==137
    assert all(selected[r['module']]['object_sha256']==r['object_sha256'] for r in a['objects'])
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v17',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),linux_revision=base['linux_revision'],scope='static 145 selected ordinary native modules; actual 137 frozen, four more local independent candidates and two new stack-qualified same-ABI alternatives separately verified in scoped graphs, no full 145 aggregate or original corpus; no production/full Linux.',selected_modules=sorted(selected.values(),key=lambda x:x['module']),new_ordinary_this_line=len(new),existing_main=base['existing_main'],cross_pr_math_provider_excluded_from_new_count=base['cross_pr_math_provider_excluded_from_new_count'],unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,actual_137_link=base['actual_137_link'],actual_137_link_sha256=base['actual_137_link_sha256'],actual_123_link=base['actual_123_link'],actual_123_link_sha256=base['actual_123_link_sha256'],added_local_exact_graph_receipts=receipts,added_source_lock_sha256=locks,additional_mutually_exclusive_variants=alts,complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',stock_KUnit_runtime='NOT_RUN',nls_complex_full_mapping_HOLD=base['nls_complex_full_mapping_HOLD'],nls_actual_registry_module_init_and_exit='HOLD',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
