#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static exact selected ordinary formatter graphs, same-ABI caller replacement."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v4 as prior
import argparse,json,re
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v4.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v5.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};assert len(selected)==67;sources={}
    for name in ('native-linux-printf-number-values-v1-linux-source-lock.json','native-linux-printf-string-values-v1-linux-source-lock.json','native-linux-printf-special-hex-values-v1-linux-source-lock.json','native-linux-printf-widen-values-v1-linux-source-lock.json','native-linux-printf-string-widen-link-v2.json'):
        path=ROOT/'compatibility'/name;data=json.loads(path.read_text());sources[name]=sha(path.read_bytes())
        if name.endswith('widen-link-v2.json'):old=selected.pop(data['historical_mutually_exclusive'])
        for p in data.get('selected_modules',data.get('native_modules',[])):
            r=dict(module=p['module'],source_sha256=p['source_sha256'],object_sha256=p['object_sha256'],exports=p['exports'],imports=p['imports'],recorded_relocations=p['import_relocations'])
            if r['module'] in selected:assert selected[r['module']]==r
            else:selected[r['module']]=r
    assert old['exports']==selected['linux_printf_string_widen_link_v2']['exports']
    syms={};edges=[]
    for n,r in selected.items():
        raw=(ROOT/'src'/(n+'.hepta')).read_bytes();assert sha(raw)==r['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(r['exports'])
        for sym in r['exports']:assert sym not in syms;syms[sym]=n
        for dest in r['recorded_relocations']:edges.append((n,dest))
    assert all(dest in syms for n,dest in edges);main=set(base['existing_main']);ext=set(base['cross_pr_math_provider_excluded_from_new_count']);new=set(syms)-main-ext;assert (len(selected),len(syms),len(edges),len(new))==(71,221,156,212)
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v5',linux_revision=base['linux_revision'],scope='static selected ordinary formatters and same ABI selected alternative; no complete original C corpus',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),selected_modules=sorted(selected.values(),key=lambda r:r['module']),new_ordinary_this_line=len(new),existing_main=sorted(main),cross_pr_math_provider_excluded_from_new_count=sorted(ext),unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,new_source_evidence_sha256=sources,unselected_same_abi_alternative=base['unselected_same_abi_alternative'],historical_mutually_exclusive_string=old,complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
