#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static exact selected ordinary module ledger following decimal graph additions."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v2 as prior
import json,re,argparse
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v2.json'
OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v3.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text())
    selected={r['module']:r for r in base['selected_modules']};assert len(selected)==62
    old=selected.pop('linux_string_get_size_v1');assert old['exports']==['native_linux_string_get_size_v1']
    sources={}
    for filename in ('native-linux-num-to-str-v1-linux-source-lock.json','native-linux-string-get-size-decimal-link-v2.json','native-linux-seq-decimal-values-v1-linux-source-lock.json'):
        path=ROOT/'compatibility'/filename;data=json.loads(path.read_text());sources[filename]=sha(path.read_bytes())
        for p in data.get('selected_modules',data.get('native_modules',[])):
            r=dict(module=p['module'],source_sha256=p['source_sha256'],object_sha256=p['object_sha256'],exports=p['exports'],imports=p['imports'],recorded_relocations=p['import_relocations'])
            if r['module'] in selected:assert selected[r['module']]==r
            else:selected[r['module']]=r
    syms={};edges=[]
    for n,r in selected.items():
        raw=(ROOT/'src'/(n+'.hepta')).read_bytes();assert sha(raw)==r['source_sha256']
        assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(r['exports'])
        for sym in r['exports']:assert sym not in syms;syms[sym]=n
        for target in r['recorded_relocations']:edges.append((n,target))
    assert all(t in syms for n,t in edges)
    main=set(base['existing_main']);external=set(base['cross_pr_math_provider_excluded_from_new_count'])|{'native_linux_div_u64_scalar_v1','native_linux_div_u64_remainder_scalar_v1'}
    new=set(syms)-main-external;assert len(selected)==65 and len(syms)==215 and len(new)==206 and len(edges)==147,(len(selected),len(syms),len(new),len(edges))
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v3',linux_revision=base['linux_revision'],scope='static exact selected roster following actual small decimal graphs; not a complete selected link or original-C corpus',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),previous_actual_62_module_link='validation/native-linux-ordinary-post-v8-link-smoke-v2-20261224/report.json',historical_mutually_exclusive=old,selected_modules=sorted(selected.values(),key=lambda r:r['module']),new_ordinary_this_line=len(new),existing_main=sorted(main),cross_pr_math_provider_excluded_from_new_count=sorted(external),unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,new_source_evidence_sha256=sources,complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
