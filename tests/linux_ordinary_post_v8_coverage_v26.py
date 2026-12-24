#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New ordinary font geometry and reverse decimal projections; frozen actual179 retained."""
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
import linux_ordinary_post_v8_coverage_v21 as helpers
import argparse,json,tempfile,shutil,os
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v25.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v26.json'
def generate(swab,comp,crc16,crc32le,crc32extra):
    assert sha(PREVIOUS.read_bytes())=='f626b418f8e97b08ccaca1827823da434145302e406cf26f5abf0ca54ccae877';base=json.loads(PREVIOUS.read_text())
    assert sha(comp.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    selected={r['module']:r for r in base['selected_modules']};additional={};alts=list(base['additional_mutually_exclusive_variants'])
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for profile,name,n,file,key in [('font-glyph-values-v1','linux_font_glyph_rotate_supplied_v1',0,'receipt.json',''),('font-glyph-scalar-values-v1','linux_font_glyph_scalar_supplied_v1',0,'receipt.json',''),('put-dec-reverse-v1','linux_put_dec_reverse_values_v1',0,'report.json','')]:
            p=ROOT/'validation'/('native-linux-'+profile+'-20261224')/file;r=json.loads(p.read_text());assert name not in selected and r['status'] in ('PASS','PASS_VALUE_SCOPE')
            selected[name]=helpers.inspect(comp,d,name,(ROOT/'src'/(name+'.hepta')).read_bytes(),r[key+'source_sha256'],r[key+'object_sha256'],n)
            additional[name]=dict(receipt=str(p.relative_to(ROOT)),sha256=sha(p.read_bytes()),scope=r['scope'],status=r['status'])
    syms={};edges=[]
    for name,r in selected.items():
        for e in r['exports']:assert e not in syms;syms[e]=name
        edges.extend((name,e) for e in r['recorded_relocations'])
    local=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    for r in base['external_provider_modules']:
        for e in r['exports']:assert e not in syms;syms[e]=r['module']
    assert all(e in syms for _,e in edges);assert (len(selected),local,len(syms),len(edges),len(new))==(178,618,628,333,609)
    q=dict(base);q.update(schema='heptakernel.ordinary-lib-post-v8-inventory.v26',scope='Static 178 selected local ordinary modules plus four exact external providers, frozen actual179 graph retained. Three genuinely new objects: anonymous glyph rotation (three original mode functions one export), four raw glyph scalar numeric projections, and reverse decimal scratch (three original helpers one export). Same-ABI alternatives remain mutually exclusive. No full182 actual aggregate or real display, identifiers, formatting system, or kernel.',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),selected_modules=sorted(selected.values(),key=lambda r:r['module']),modules=len(selected),unique_symbols=local,combined_graph_modules=len(selected)+len(base['external_provider_modules']),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),new_ordinary_this_line=len(new),added_local_exact_graph_receipts=additional,additional_mutually_exclusive_variants=alts,previous_actual_179_graph='validation/native-linux-ordinary-post-v8-link-smoke-v11-20261224/report.json',actual_182_aggregate='NOT_RUN',three_original_put_dec_functions_one_export=True)
    return q
def main():
    p=argparse.ArgumentParser()
    for n in ('swab-source','compiler','crc16','crc32le','crc32extra'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source,a.compiler,a.crc16,a.crc32le,a.crc32extra),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
