#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary selected ledger and actual pinned complete NLS source denominator."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v6 as prior
import linux_nls_singlebyte_native_v1 as single
ROSTER=None
import argparse,json,re
assert __debug__
ROSTER=ROOT/'tests/linux_reference/nls_source_roster_locked/singlebyte-roster-v7.json'
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v6.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v7.json';TREE=ROOT/'tests/linux_reference/nls_source_roster_locked/tree.txt'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};assert len(selected)==77;sources={};profiledata={k:(r['filename'],r['source_sha256'],r['git_blob'],r['reverse_pages']) for k,r in json.loads(ROSTER.read_text())['profiles'].items()};newprofiles=[]
    for tag,(name,s,b,k) in sorted(profiledata.items()):
        n='linux_nls_'+tag+'_values_v1';path=ROOT/'compatibility'/('native-linux-nls-'+tag.replace('_','-')+'-values-v1-linux-source-lock.json');data=json.loads(path.read_text());sources[path.name]=sha(path.read_bytes());raw=single.locked(single.BASE/name,s,b);defs=re.findall(r'^static\s+(?:int|void)\s+(?:__init\s+|__exit\s+)?(\w+)\(',raw,re.M);assert len(defs)==4 and defs[:2]==['uni2char','char2uni'];newprofiles.append(dict(profile=tag,file=name,original_source_sha256=s,original_git_blob=b,ordinary_private_candidates=defs[:2],held_init_exit=defs[2:],reverse_pages=k,new_exports=6))
        for p in data['native_modules']:
            r=dict(module=p['module'],source_sha256=p['source_sha256'],object_sha256=p['object_sha256'],exports=p['exports'],imports=p['imports'],recorded_relocations=p['import_relocations'])
            if r['module'] in selected:assert selected[r['module']]==r
            else:selected[r['module']]=r
    syms={};edges=[]
    for n,r in selected.items():
        raw=(ROOT/'src'/(n+'.hepta')).read_bytes();assert sha(raw)==r['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(r['exports'])
        for sym in r['exports']:assert sym not in syms;syms[sym]=n
        for dest in r['recorded_relocations']:edges.append((n,dest))
    assert all(dest in syms for n,dest in edges);main=set(base['existing_main']);external=set(base['cross_pr_math_provider_excluded_from_new_count']);new=set(syms)-main-external;assert (len(selected),len(syms),len(edges),len(new))==(86,309,175,300)
    assert sha(TREE.read_bytes())=='5fdbf29111e20ec6ea10e4047286982f1a95603522190b71f0a86a3a8379e465';roster={r['file']:r for r in newprofiles};rows=[]
    for line in TREE.read_text().splitlines():
        mode,typ,blob,name=line.split();assert typ=='blob';
        if not name.endswith('.c'):continue
        if name in roster:assert roster[name]['original_git_blob']==blob;status='ordinary fixed table candidates tested; original registration HOLD'
        elif name=='nls_cp437.c':assert blob=='ab880499ea3212c026ef02617adfbcab7d8e48ac';status='ordinary fixed table candidates tested; original registration HOLD'
        elif name=='nls_base.c':status='ordinary scalar/stream/default candidates tested; registry and actual module HOLD'
        else:status='HOLD unimplemented source file (ordinary profile may remain to be audited)'
        rows.append(dict(original_file=name,git_blob=blob,status=status,production_replaced=False))
    assert len(rows)==53;fixed=sum(r['status'].startswith('ordinary fixed') for r in rows);assert fixed==17
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v7',linux_revision=base['linux_revision'],scope='static selected source/object coverage, exact pinned NLS source denominator; no complete aggregate original-C corpus',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),previous_actual_77_link='validation/native-linux-ordinary-post-v8-link-smoke-v4-20261224/report.json',selected_modules=sorted(selected.values(),key=lambda r:r['module']),new_ordinary_this_line=len(new),existing_main=sorted(main),cross_pr_math_provider_excluded_from_new_count=sorted(external),unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,exact_nls_source_tree_git_sha='f7b34c9805f7cd0e2a7c794ef01c2bc64236214d',exact_nls_source_tree_listing_sha256=sha(TREE.read_bytes()),nls_C_source_files=53,nls_fixed_profiles_with_ordinary_candidates=fixed,nls_base_partial=1,nls_other_source_files_HOLD=53-fixed-1,nls_source_files=rows,nls_fixed_profiles=newprofiles,source_evidence_sha256=sources,roster_sha256=sha(ROSTER.read_bytes()),unselected_same_abi_alternative=base['unselected_same_abi_alternative'],complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
