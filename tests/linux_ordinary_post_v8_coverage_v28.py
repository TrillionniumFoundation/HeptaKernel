#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New explicit decimal scratch caller and literal numeric extraction scopes; frozen actual184 retained."""
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
import linux_ordinary_post_v8_coverage_v21 as helpers
import argparse,json,tempfile,shutil,os
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v27.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v28.json'
def generate(swab,comp,crc16,crc32le,crc32extra):
    assert sha(PREVIOUS.read_bytes())=='5e70b2f33d331dc0409f377c7af220f4684b01ab1dcf0cd2066d0b6003e12494';base=json.loads(PREVIOUS.read_text())
    assert sha(comp.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    selected={r['module']:r for r in base['selected_modules']};additional={};alts=list(base['additional_mutually_exclusive_variants'])
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for profile,name,n,file,key in [('num-to-str-scratch-v1','linux_num_to_str_scratch_values_v1',4,'report.json',''),('842-literal-data-v1','linux_842_literal_data_supplied_v1',1,'receipt.json','')]:
            p=ROOT/'validation'/('native-linux-'+profile+'-20261224')/file;r=json.loads(p.read_text());assert name not in selected and r['status'] in ('PASS','PASS_VALUE_SCOPE')
            selected[name]=helpers.inspect(comp,d,name,(ROOT/'src'/(name+'.hepta')).read_bytes(),r[key+'source_sha256'],r[key+'object_sha256'],n)
            additional[name]=dict(receipt=str(p.relative_to(ROOT)),sha256=sha(p.read_bytes()),scope=r['scope'],status=r['status'])
        for path,name,old in [('validation/native-linux-num-to-str-scratch-stack-alt-v1-20261224/report.json','linux_num_to_str_scratch_stack_alt_v1','linux_num_to_str_scratch_values_v1'),('validation/native-linux-842-literal-data-compact-v1-20261224/receipt.json','linux_842_literal_data_supplied_compact_v1','linux_842_literal_data_supplied_v1')]:
            p=ROOT/path;r=json.loads(p.read_text());a=helpers.inspect(comp,d,name,(ROOT/'src'/(name+'.hepta')).read_bytes(),r['source_sha256'],r['object_sha256'],0)
            assert a['exports']==selected[old]['exports']
            alts.append(dict(module=name,alternative_to=old,same_exports=a['exports'],source_sha256=a['source_sha256'],object_sha256=a['object_sha256'],receipt=str(p.relative_to(ROOT)),receipt_sha256=sha(p.read_bytes()),select_one_provider_only=True,excluded_from_unique_and_selected_counts=True))
    syms={};edges=[]
    for name,r in selected.items():
        for e in r['exports']:assert e not in syms;syms[e]=name
        edges.extend((name,e) for e in r['recorded_relocations'])
    local=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    for r in base['external_provider_modules']:
        for e in r['exports']:assert e not in syms;syms[e]=r['module']
    assert all(e in syms for _,e in edges);assert (len(selected),local,len(syms),len(edges),len(new))==(182,626,636,341,617)
    q=dict(base);q.update(schema='heptakernel.ordinary-lib-post-v8-inventory.v28',scope='Static 182 selected local ordinary modules plus four exact external providers. Frozen actual184 retained. Two new selected objects: explicit supplied 24-byte scratch num_to_str fixed profile wrappers (two exports on already covered original function, no new original function count), and anonymous literal numerical extraction with exact typed next-bits. Old typed conservative stack HOLD preserved; scratch standalone alternate passes, literal standalone alternate HOLD. Mutually exclusive alternatives not simultaneous, no full186 actual graph, no real decoder, formatter, kernel or production.',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),selected_modules=sorted(selected.values(),key=lambda r:r['module']),modules=len(selected),unique_symbols=local,combined_graph_modules=len(selected)+len(base['external_provider_modules']),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),new_ordinary_this_line=len(new),added_local_exact_graph_receipts=additional,additional_mutually_exclusive_variants=alts,previous_actual_184_graph='validation/native-linux-ordinary-post-v8-link-smoke-v12-20261224/report.json',actual_186_aggregate='NOT_RUN',num_to_str_explicit_scratch_two_new_exports_one_already_covered_original_function=True,original_842_literal_stack_hold_preserved=True)
    return q
def main():
    p=argparse.ArgumentParser()
    for n in ('swab-source','compiler','crc16','crc32le','crc32extra'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source,a.compiler,a.crc16,a.crc32le,a.crc32extra),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
