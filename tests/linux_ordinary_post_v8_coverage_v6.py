#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static exact selected ordinary append helper alternatives and byte mapping roster."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v5 as prior
import linux_nls_singlebyte_native_v1 as single
from linux_nls_singlebyte_native_v2 import EXTRA as second
from linux_nls_singlebyte_native_v3 import EXTRA as third
import argparse,json,re
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v5.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v6.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};assert len(selected)==71;sources={};old=[];profiles=[]
    names=['native-linux-seq-append-values-v1-linux-source-lock.json','native-linux-seq-numeric-append-link-v2.json']+[f'native-linux-nls-{tag.replace("_","-")}-values-v1-linux-source-lock.json' for tag in sorted(set(second)|set(third))]
    for name in names:
        path=ROOT/'compatibility'/name;data=json.loads(path.read_text());sources[name]=sha(path.read_bytes())
        if name=='native-linux-seq-numeric-append-link-v2.json':
            for n in data['historical_mutually_exclusive']:old.append(selected.pop(n))
        for p in data.get('selected_modules',data.get('native_modules',[])):
            r=dict(module=p['module'],source_sha256=p['source_sha256'],object_sha256=p['object_sha256'],exports=p['exports'],imports=p['imports'],recorded_relocations=p['import_relocations'])
            if r['module'] in selected:assert selected[r['module']]==r
            else:selected[r['module']]=r
    syms={};edges=[]
    for n,r in selected.items():
        raw=(ROOT/'src'/(n+'.hepta')).read_bytes();assert sha(raw)==r['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(r['exports'])
        for sym in r['exports']:assert sym not in syms;syms[sym]=n
        for dest in r['recorded_relocations']:edges.append((n,dest))
    for r in old:assert set(r['exports'])==set(selected[syms[r['exports'][0]]]['exports'])
    for tag,(p,s,b,k) in sorted({**second,**third}.items()):
        raw=single.locked(single.BASE/p,s,b);defs=re.findall(r'^static\s+(?:int|void)\s+(?:__init\s+|__exit\s+)?(\w+)\(',raw,re.M);assert len(defs)==4 and defs[:2]==['uni2char','char2uni'];exports=['native_linux_nls_'+tag+'_'+op+'_v1' for op in single.OPS];assert set(exports)<=set(syms);profiles.append(dict(profile=tag,original_source_sha256=s,original_git_blob=b,original_reverse_pages=k,ordinary_private_candidate_functions=defs[:2],held_init_exit_functions=defs[2:],fixed_header_profiles=sorted(set(exports)-{'native_linux_nls_'+tag+'_'+op+'_v1' for op in defs[:2]})))
    assert all(dest in syms for n,dest in edges);main=set(base['existing_main']);external=set(base['cross_pr_math_provider_excluded_from_new_count']);new=set(syms)-main-external;assert (len(selected),len(syms),len(edges),len(new))==(77,255,166,246),(len(selected),len(syms),len(edges),len(new))
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v6',linux_revision=base['linux_revision'],scope='static selected ordinary sources/objects, no complete actual selected aggregate corpus',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),previous_actual_71_link='validation/native-linux-ordinary-post-v8-link-smoke-v3-20261224/report.json',selected_modules=sorted(selected.values(),key=lambda r:r['module']),new_ordinary_this_line=len(new),existing_main=sorted(main),cross_pr_math_provider_excluded_from_new_count=sorted(external),unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,new_source_evidence_sha256=sources,unselected_same_abi_alternative=base['unselected_same_abi_alternative'],historical_mutually_exclusive_decimal_hex=old,new_fixed_codepage_source_coverage=profiles,complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
