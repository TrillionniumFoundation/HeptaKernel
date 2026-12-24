#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static selected ordinary index, with new exact-object receipts and same-ABI exclusions."""
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA
from linux_string_move_native_v1 import native
import linux_ordinary_post_v8_coverage_v19 as prior
import argparse,json,re,tempfile,shutil,os
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v19.json'
OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v20.json'
def receipt(name):
    p=ROOT/'validation'/('native-linux-'+name+'-20261224')/'report.json'
    return p,json.loads(p.read_text())
def generate(swab,comp):
    base=prior.generate(swab);assert base==json.loads(PREVIOUS.read_text())
    assert sha(comp.read_bytes())==COMPILER_SHA
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(2<<20) and os.statvfs(ROOT).f_favail>=70000
    selected={r['module']:r for r in base['selected_modules']};additional={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for profile,name,n in [('dhry-supplied-record-projection-v1','linux_dhry_supplied_record_projection_v1',3),('dhry-fixed-loop-control-v1','linux_dhry_fixed_loop_control_v1',8),('stable-index-sort-values-v1','linux_stable_index_sort_values_v1',3),('xxh32-supplied-values-v1','linux_xxh32_supplied_values_v1',0)]:
            p,r=receipt(profile);assert name not in selected
            raw=(ROOT/'src'/(name+'.hepta')).read_bytes();obj=native(comp,raw);f=d/(name+'.o');f.write_bytes(obj)
            pin=next(x for x in r['graph']['modules'] if x['module']==name) if 'graph' in r else r
            assert (sha(raw),sha(obj))==(pin['source_sha256'],pin['object_sha256'])
            imports=sorted(set(re.findall(r'^import (\w+)\(',raw.decode(),re.M)))
            exports=sorted(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))
            reloc=run('readelf','-Wr',str(f)).decode();targets=re.findall(r'R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4',reloc)
            assert len(targets)==n==len(re.findall(r'\bR_X86_64_\w+',reloc)) and set(targets)==set(imports)
            selected[name]=dict(module=name,source_sha256=sha(raw),object_sha256=sha(obj),exports=exports,imports=imports,recorded_relocations=targets)
            additional[profile]=dict(receipt=str(p.relative_to(ROOT)),sha256=sha(p.read_bytes()),scope=r['scope'],status=r['status'])
    alts=list(base['additional_mutually_exclusive_variants'])
    for profile,name,old,keys in [('dhry-fixed-loop-fused-alt-v1','linux_dhry_fixed_loop_fused_alt_v1','linux_dhry_fixed_loop_control_v1','new_source_object'),('dhry-fixed-loop-stock-admission-v2','linux_dhry_fixed_loop_fused_admission_v2','linux_dhry_fixed_loop_control_v1','new_admission_pins'),('stable-index-sort-stack-alt-v1','linux_stable_index_sort_stack_alt_v1','linux_stable_index_sort_values_v1',None),('xxh32-supplied-stack-alt-v1','linux_xxh32_supplied_stack_alt_v1','linux_xxh32_supplied_values_v1','new_source_object')]:
        p,r=receipt(profile);pin=r[keys] if keys else [r['source_sha256'],r['object_sha256']];raw=(ROOT/'src'/(name+'.hepta')).read_bytes()
        assert sha(raw)==pin[0] and sha(native(comp,raw))==pin[1]
        ex=sorted(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','));assert ex==selected[old]['exports']
        alts.append(dict(module=name,alternative_to=old,same_exports=ex,source_sha256=pin[0],object_sha256=pin[1],receipt=str(p.relative_to(ROOT)),receipt_sha256=sha(p.read_bytes()),select_one_provider_only=True,excluded_from_unique_and_selected_counts=True))
    syms={};edges=[]
    for name,r in selected.items():
        assert sha((ROOT/'src'/(name+'.hepta')).read_bytes())==r['source_sha256']
        for e in r['exports']:assert e not in syms;syms[e]=name
        edges.extend((name,e) for e in r['recorded_relocations'])
    local=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    for r in base['external_provider_modules']:
        assert sha(swab.read_bytes())==r['source_sha256']
        for e in r['exports']:assert e not in syms;syms[e]=r['module']
    assert all(e in syms for _,e in edges);assert (len(selected),local,len(syms),len(edges),len(new))==(155,579,584,312,570)
    q=dict(base)
    q.update(schema='heptakernel.ordinary-lib-post-v8-inventory.v20',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),scope='Static 155 local selected ordinary modules + 1 exact external swap. Frozen actual 148 graph and separate ordinary component receipts; new actual stable radix, Dhrystone and XXH32 same-ABI alternatives excluded from simultaneous selection. No actual complete 156 selected graph or original corpus.',selected_modules=sorted(selected.values(),key=lambda r:r['module']),modules=len(selected),unique_symbols=local,combined_graph_modules=len(selected)+len(base['external_provider_modules']),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),new_ordinary_this_line=len(new),added_local_exact_graph_receipts=additional,additional_mutually_exclusive_variants=alts)
    return q
def main():
    p=argparse.ArgumentParser();p.add_argument('--swab-source',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source,a.compiler),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
