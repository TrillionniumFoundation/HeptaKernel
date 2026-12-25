#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static local and explicit canonical external ordinary candidate selection."""
from linux_string_native_v1 import ROOT,sha
import linux_ordinary_post_v8_coverage_v17 as prior
import argparse,json,re,hashlib
from pathlib import Path
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v17.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v18.json'
def generate(swab):
    base=prior.generate();assert base==json.loads(PREVIOUS.read_text());selected={r['module']:r for r in base['selected_modules']};receipts={};locks={}
    p=ROOT/'compatibility/native-linux-fourcc-literal-ascii-values-v1-linux-source-lock.json';l=json.loads(p.read_text());locks[p.name]=sha(p.read_bytes());rp=ROOT/'validation/native-linux-fourcc-literal-ascii-values-v1-20261224/report.json';r=json.loads(rp.read_text());assert r['status']=='PASS' and r['production_symbols_replaced']==0 and r['graph']['modules']==l['native_modules']
    external=[]
    for m in l['native_modules']:
        n=dict(module=m['module'],source_sha256=m['source_sha256'],object_sha256=m['object_sha256'],exports=m['exports'],imports=m['imports'],recorded_relocations=m['import_relocations'])
        if n['module'] in selected:assert selected[n['module']]==n
        elif n['module']=='linux_scalar_byte_swap_values_v1':
            pin=l['external_shared_swap_source'];raw=swab.read_bytes();assert sha(raw)==n['source_sha256']==pin['source_sha256'] and sha(raw)==pin['source_sha256'] and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==pin['git_blob'];assert n['object_sha256']==pin['object_sha256']
            external.append(dict(n,source_external=True,canonical_provider=pin,do_not_duplicate=True))
        else:selected[n['module']]=n
    assert len(external)==1
    receipts['fourcc-literal-ascii-values']=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'],original_C_comparisons=r['original_C_comparisons'])
    rp=ROOT/'validation/native-linux-taus113-supplied-bytes-v1-20261224/report.json';r=json.loads(rp.read_text());assert r['status']=='PASS';n='linux_taus113_supplied_bytes_v1';assert n not in selected
    selected[n]=dict(module=n,source_sha256=r['source_sha256'],object_sha256=r['native_object_sha256'],exports=['native_linux_taus113_supplied_bytes_v1'],imports=[],recorded_relocations=[])
    receipts['taus113-supplied-bytes']=dict(receipt=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),scope=r['scope'],original_C_calls=r['original_C_calls'],native_calls=r['native_calls'])
    syms={};edges=[]
    for name,rec in selected.items():
        raw=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==rec['source_sha256'];assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(rec['exports']);assert set(re.findall(r'^import (\w+)\(',raw.decode(),re.M))==set(rec['imports'])
        for sym in rec['exports']:assert sym not in syms;syms[sym]=name
        for dst in rec['recorded_relocations']:edges.append((name,dst))
    local_unique=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    for rec in external:
        raw=swab.read_bytes();assert set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))==set(rec['exports']);assert not rec['imports'] and not rec['recorded_relocations']
        for sym in rec['exports']:assert sym not in syms;syms[sym]=rec['module']
    assert all(dst in syms for _,dst in edges);assert (len(selected),len(external),local_unique,len(syms),len(edges),len(new))==(147,1,565,570,297,556),(len(selected),local_unique,len(syms),len(edges),len(new))
    ap=ROOT/base['actual_137_link'];a=json.loads(ap.read_text());assert sha(ap.read_bytes())==base['actual_137_link_sha256'] and a['unique_exports']==552 and len(a['objects'])==137
    assert all(selected[r['module']]['object_sha256']==r['object_sha256'] for r in a['objects'])
    evidence={}
    for tag in ('taus113-supplied-abi-width-v1','taus113-supplied-bytes-be-v1','ordinary-array-packing-taus-joint-v1'):
        path=ROOT/f'validation/native-linux-{tag}-20261224/report.json';evidence[str(path.relative_to(ROOT))]=sha(path.read_bytes())
    return dict(schema='heptakernel.ordinary-lib-post-v8-inventory.v18',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),linux_revision=base['linux_revision'],scope='static 147 local selected ordinary modules plus one required canonical #434 external source; actual previous 137 frozen. Old 4 mutually exclusive stack alternatives excluded from simultaneous graph; separate 13-export joint receipt retained. No complete actual 148 aggregate until separately measured, stock KUnit or production.',selected_modules=sorted(selected.values(),key=lambda x:x['module']),external_provider_modules=external,new_ordinary_this_line=len(new),existing_main=base['existing_main'],cross_pr_math_provider_excluded_from_new_count=base['cross_pr_math_provider_excluded_from_new_count'],external_swap_provider_excluded_from_new_count=external[0]['exports'],unique_symbols=local_unique,modules=len(selected),combined_graph_modules=len(selected)+len(external),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),static_symbol_dependencies_resolve_with_exact_external_provider=True,actual_137_link=base['actual_137_link'],actual_137_link_sha256=base['actual_137_link_sha256'],actual_123_link=base['actual_123_link'],actual_123_link_sha256=base['actual_123_link_sha256'],added_local_exact_graph_receipts=receipts,added_source_lock_sha256=locks,additional_original_width_and_joint_receipts=evidence,additional_mutually_exclusive_variants=base['additional_mutually_exclusive_variants'],complete_selected_actual_link='NOT_RUN',complete_selected_original_c_corpus='NOT_RUN',stock_KUnit_runtime='NOT_RUN',nls_complex_full_mapping_HOLD=base['nls_complex_full_mapping_HOLD'],nls_actual_registry_module_init_and_exit='HOLD',production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--swab-source',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
