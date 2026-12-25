#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Frozen ordinary roster plus complete NLS stateless-source coverage denominator."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v8 as prior
import linux_nls_singlebyte_native_v1 as single
import linux_nls_ucs2_upper_generate_v1 as ucs2
import argparse,json,re
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v8.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v9.json';ROSTER=ROOT/'tests/linux_reference/nls_source_roster_locked/singlebyte-roster-v9.json'
def generate():
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};assert len(selected)==95;sources={};profiledata=json.loads(ROSTER.read_text())['profiles'];profiles=[]
    def include(path):
        data=json.loads(path.read_text());sources[path.name]=sha(path.read_bytes())
        for p in data['native_modules']:
            r=dict(module=p['module'],source_sha256=p['source_sha256'],object_sha256=p['object_sha256'],exports=p['exports'],imports=p['imports'],recorded_relocations=p['import_relocations'])
            if r['module'] in selected:assert selected[r['module']]==r
            else:selected[r['module']]=r
        return data
    for tag,pinfo in sorted(profiledata.items()):
        name,s,b,k=(pinfo[key] for key in ('filename','source_sha256','git_blob','reverse_pages'));path=ROOT/'compatibility'/('native-linux-nls-'+tag.replace('_','-')+'-values-v1-linux-source-lock.json');data=include(path);raw=single.locked(single.BASE/name,s,b);defs=re.findall(r'^static\s+(?:int|void)\s+(?:__init\s+|__exit\s+)?(\w+)\(',raw,re.M);assert len(defs)==4 and defs[:2]==['uni2char','char2uni'];profiles.append(dict(profile=tag,file=name,original_source_sha256=s,original_git_blob=b,ordinary_private_candidates=defs[:2],held_init_exit=defs[2:],reverse_pages=k,new_exports=6))
    special={};header_profiles=[]
    for profile in ('koi8-ru','utf8-callback','ucs2-upper','ucs2-read','ucs2-write'):
        name='native-linux-nls-'+profile+'-values-v1-linux-source-lock.json';l=include(ROOT/'compatibility'/name);special[profile]=l.get('ordinary_original_callbacks',l.get('ordinary_original_header_profiles'));header_profiles.extend(l.get('ordinary_original_header_profiles',[]))
    head=ucs2.original()['nls_ucs2_utils.h'];actual=re.findall(r'^static inline(?:\s|\n)+[^{};]*?\b(Uni\w+)\s*\(',head,re.M);assert len(actual)==14 and set(header_profiles)==set(actual),actual
    syms={};edges=[]
    for n,r in selected.items():
        raw=(ROOT/'src'/(n+'.hepta')).read_bytes();assert sha(raw)==r['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(r['exports'])
        for sym in r['exports']:assert sym not in syms;syms[sym]=n
        for dest in r['recorded_relocations']:edges.append((n,dest))
    assert all(dest in syms for n,dest in edges);main=set(base['existing_main']);external=set(base['cross_pr_math_provider_excluded_from_new_count']);new=set(syms)-main-external;assert (len(selected),len(syms),len(edges),len(new))==(118,497,225,488),(len(selected),len(syms),len(edges),len(new))
    rows=[];pindex={r['file']:r for r in profiles}
    for row in base['nls_source_files']:
        r=dict(row);name=r['original_file']
        if name in pindex:assert pindex[name]['original_git_blob']==r['git_blob'];r['status']='ordinary fixed table candidates tested; original registration HOLD'
        elif name=='nls_koi8-ru.c':r['status']='ordinary fixed KOI8-U dependency callback candidates tested; actual load/registry HOLD'
        elif name=='nls_utf8.c':r['status']='ordinary named scalar callback and fixed identity candidates tested; actual module init/registry HOLD'
        elif name=='nls_ucs2_utils.c':r['status']='fixed pinned case data and all 14 ordinary header function candidates tested; actual mutable global data/filesystem policy HOLD'
        rows.append(r)
    fixed=sum(r['status'].startswith('ordinary fixed table') for r in rows);held=[r['original_file'] for r in rows if r['status'].startswith('HOLD unimplemented')];assert len(rows)==53 and fixed==44 and set(held)=={'nls_cp932.c','nls_cp936.c','nls_cp949.c','nls_cp950.c','nls_euc-jp.c'}
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v9',linux_revision=base['linux_revision'],scope='static frozen selected sources/objects; NLS ordinary scoped source denominator, no actual registry/filesystem or complete aggregate original C',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),previous_actual_95_link='validation/native-linux-ordinary-post-v8-link-smoke-v5-20261224/report.json',selected_modules=sorted(selected.values(),key=lambda r:r['module']),new_ordinary_this_line=len(new),existing_main=sorted(main),cross_pr_math_provider_excluded_from_new_count=sorted(external),unique_symbols=len(syms),modules=len(selected),recorded_relocations=len(edges),static_symbol_dependencies_resolve=True,exact_nls_source_tree_git_sha=base['exact_nls_source_tree_git_sha'],exact_nls_source_tree_listing_sha256=base['exact_nls_source_tree_listing_sha256'],nls_C_source_files=53,nls_fixed_profiles_with_ordinary_candidates=fixed,nls_base_partial=1,nls_special_callback_or_header_partial=3,nls_other_source_files_HOLD=held,nls_source_files=rows,nls_fixed_profiles=profiles,nls_special_profile_original_functions=special,nls_ucs2_header_explicit_functions=sorted(actual),nls_ucs2_header_ordinary_candidate_count=len(actual),source_evidence_sha256=sources,roster_sha256=sha(ROSTER.read_bytes()),unselected_same_abi_alternative=base['unselected_same_abi_alternative'],complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
