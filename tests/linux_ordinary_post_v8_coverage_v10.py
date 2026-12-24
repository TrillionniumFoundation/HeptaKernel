#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freeze all five explicit partial complex NLS profiles, not full multibyte mappings."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v9 as prior
import argparse,json,re
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v9.json'
OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};partial={};locks={}
    for name in ('cp932','cp936','cp949','cp950','euc-jp'):
        path=ROOT/'compatibility'/f'native-linux-nls-{name}-finite-values-v1-linux-source-lock.json'
        r=json.loads(path.read_text());locks[path.name]=sha(path.read_bytes())
        receipt=ROOT/'validation'/f'native-linux-nls-{name}-finite-values-v1-20261224'/'report.json'
        rr=json.loads(receipt.read_text());assert rr['status']=='PASS' and rr['original_git_blob']==r['original_git_blob'] and rr['original_source_sha256']==r['original_source_sha256'] and rr['production_symbols_replaced']==0
        for p in r['native_modules']:
            n=dict(module=p['module'],source_sha256=p['source_sha256'],object_sha256=p['object_sha256'],exports=p['exports'],imports=p['imports'],recorded_relocations=p['import_relocations'])
            if n['module'] in selected:assert selected[n['module']]==n
            else:selected[n['module']]=n
        partial['nls_'+name+'.c']=dict(original_git_blob=r['original_git_blob'],original_source_sha256=r['original_source_sha256'],scope=rr['scope'],original_C_comparisons=rr['original_C_comparisons'],receipt=str(receipt.relative_to(ROOT)),receipt_sha256=sha(receipt.read_bytes()),unsupported_refusals=rr.get('unsupported_refusals',rr.get('unsupported_table_reached_refusals')))
    syms={};edges=[]
    for name,r in selected.items():
        raw=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==r['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(r['exports'])
        for sym in r['exports']:assert sym not in syms;syms[sym]=name
        for dst in r['recorded_relocations']:edges.append((name,dst))
    assert all(dst in syms for _,dst in edges)
    new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    assert (len(selected),len(syms),len(edges),len(new))==(123,523,252,514),(len(selected),len(syms),len(edges),len(new))
    rows=[]
    for old in base['nls_source_files']:
        r=dict(old);name=r['original_file']
        if name in partial:
            assert r['git_blob']==partial[name]['original_git_blob']
            r['status']='explicit finite ordinary callback profile only; full multibyte mapping and registry HOLD'
        rows.append(r)
    assert len(rows)==53 and len(partial)==5 and set(partial)==set(base['nls_other_source_files_HOLD'])
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v10',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),linux_revision=base['linux_revision'],scope='static selected source/object/export identity; 53 original NLS C files: 44 fixed single-byte, 3 special local callback or header, 1 base partial and 5 explicit finite partial. Does not establish complete mappings or production.',selected_modules=sorted(selected.values(),key=lambda r:r['module']),new_ordinary_this_line=len(new),existing_main=base['existing_main'],cross_pr_math_provider_excluded_from_new_count=base['cross_pr_math_provider_excluded_from_new_count'],unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,exact_nls_source_tree_git_sha=base['exact_nls_source_tree_git_sha'],exact_nls_source_tree_listing_sha256=base['exact_nls_source_tree_listing_sha256'],nls_C_source_files=53,nls_fixed_profiles_with_ordinary_candidates=44,nls_base_partial=1,nls_special_callback_or_header_partial=3,nls_complex_explicit_finite_partial=5,nls_complex_full_mapping_HOLD=sorted(partial),nls_source_files=rows,nls_complex_partial_details=partial,source_evidence_sha256=locks,nls_actual_registry_module_init_and_exit='HOLD',previous_actual_95_link=base['previous_actual_95_link'],unselected_same_abi_alternative=base['unselected_same_abi_alternative'],complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
