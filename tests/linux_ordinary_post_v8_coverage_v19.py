#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static additional ordinary Dhrystone supplied value candidates after frozen actual 148."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v18 as prior
import argparse,json,re
from pathlib import Path
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v18.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v19.json'
def generate(swab):
    base=prior.generate(swab);assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};receipts={}
    for profile,name in [('dhry-supplied-scalar','linux_dhry_supplied_scalar_v1'),('dhry-supplied-proc8','linux_dhry_supplied_proc8_v1'),('dhry-supplied-func2','linux_dhry_supplied_func2_v1'),('dhry-supplied-proc245','linux_dhry_supplied_proc245_v1')]:
        rp=ROOT/'validation'/f'native-linux-{profile}-v1-20261224'/'report.json';r=json.loads(rp.read_text());assert r['status']=='PASS';assert name not in selected
        if profile.endswith('func2'):
            assert r['actual_PLT32_import_count']==1 and r['missing_provider_link_exit']!=0;im=['native_linux_strcmp_v1'];ex=['native_linux_dhry_func2_supplied_v1'];obj=r['native_object_sha256']
            for dep,pin in r['actual_provider_pins'].items():assert [selected[dep]['source_sha256'],selected[dep]['object_sha256']]==pin
        else:
            assert r['static_stack']['status']=='PURE_ORDINARY_FIXED_FRAME_ANALYSIS_PASS';im=[];ex=sorted(r['static_stack']['entries']);obj=r.get('object_sha256',r.get('native_object_sha256'))
        selected[name]=dict(module=name,source_sha256=r['source_sha256'],object_sha256=obj,exports=ex,imports=im,recorded_relocations=im)
        receipts[profile]=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'])
    syms={};edges=[]
    for name,rec in selected.items():
        raw=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==rec['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(rec['exports']);assert set(re.findall(r'^import (\w+)\(',raw.decode(),re.M))==set(rec['imports'])
        for sym in rec['exports']:assert sym not in syms;syms[sym]=name
        for dst in rec['recorded_relocations']:edges.append((name,dst))
    local_unique=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    external=base['external_provider_modules']
    for rec in external:
        assert sha(swab.read_bytes())==rec['source_sha256']
        for sym in rec['exports']:assert sym not in syms;syms[sym]=rec['module']
    assert all(dst in syms for _,dst in edges);assert (len(selected),len(external),local_unique,len(syms),len(edges),len(new))==(151,1,574,579,298,565),(len(selected),local_unique,len(syms),len(edges),len(new))
    ap=ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v8-20261224/report.json';a=json.loads(ap.read_text());assert a['inventory_sha256']==sha(PREVIOUS.read_bytes()) and a['unique_exports']==570 and len(a['objects'])==148
    expected={r['module']:r['object_sha256'] for r in base['selected_modules']+external};assert {r['module']:r['object_sha256'] for r in a['objects']}==expected
    altp=ROOT/'validation/native-linux-dhry-supplied-func2-stack-alt-v1-20261224/report.json';alt=json.loads(altp.read_text());alts=list(base['additional_mutually_exclusive_variants']);alternative='linux_dhry_supplied_func2_stack_alt_v1';src=(ROOT/'src'/(alternative+'.hepta')).read_bytes();pin=alt['new_source_object'];assert sha(src)==pin[0];exports=sorted(re.search(rb'^exports\((.*?)\)',src,re.M).group(1).decode().split(','));assert exports==selected['linux_dhry_supplied_func2_v1']['exports']
    alts.append(dict(module=alternative,alternative_to='linux_dhry_supplied_func2_v1',same_exports=exports,source_sha256=pin[0],object_sha256=pin[1],receipt=str(altp.relative_to(ROOT)),receipt_sha256=sha(altp.read_bytes()),select_one_provider_only=True,excluded_from_unique_and_selected_counts=True))
    ep=ROOT/'validation/native-linux-calendar-epoch-literal-link-v1-20261224/report.json'
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v19',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),linux_revision=base['linux_revision'],scope='static 151 local selected ordinary modules plus one canonical external swap provider; actual frozen 148 proof, four new Dhrystone ordinary scoped sources and new same-ABI alternate excluded from simultaneous selections; epoch composition is test-only external graph, no additional selected source. No complete 152-object actual aggregate, stock KUnit or production.',selected_modules=sorted(selected.values(),key=lambda x:x['module']),external_provider_modules=external,new_ordinary_this_line=len(new),existing_main=base['existing_main'],cross_pr_math_provider_excluded_from_new_count=base['cross_pr_math_provider_excluded_from_new_count'],external_swap_provider_excluded_from_new_count=base['external_swap_provider_excluded_from_new_count'],unique_symbols=local_unique,modules=len(selected),combined_graph_modules=len(selected)+len(external),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),static_symbol_dependencies_resolve_with_exact_external_provider=True,actual_148_link=str(ap.relative_to(ROOT)),actual_148_link_sha256=sha(ap.read_bytes()),actual_137_link=base['actual_137_link'],actual_137_link_sha256=base['actual_137_link_sha256'],added_local_exact_graph_receipts=receipts,additional_test_only_external_epoch_receipt=dict(path=str(ep.relative_to(ROOT)),sha256=sha(ep.read_bytes()),not_added_to_selected_sources=True),additional_mutually_exclusive_variants=alts,complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',stock_KUnit_runtime='NOT_RUN',nls_complex_full_mapping_HOLD=base['nls_complex_full_mapping_HOLD'],nls_actual_registry_module_init_and_exit='HOLD',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--swab-source',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
