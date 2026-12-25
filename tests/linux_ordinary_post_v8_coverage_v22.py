#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three new bounded LZ4 numerical projections after actual frozen ordinary166."""
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
import linux_ordinary_post_v8_coverage_v21 as prior
import argparse,json,tempfile,shutil,os
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v21.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v22.json'
def generate(swab,comp,crc16,crc32le,crc32extra):
    base=prior.generate(swab,comp,crc16,crc32le,crc32extra);assert base==json.loads(PREVIOUS.read_text())
    assert sha(comp.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    selected={r['module']:r for r in base['selected_modules']};additional={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for profile,name,n in [('lz4-supplied-scalar-v1','linux_lz4_supplied_scalar_v1',0),('lz4-count-supplied-values-v1','linux_lz4_count_supplied_values_v1',1),('lz4-bound-supplied-v1','linux_lz4_bound_supplied_v1',0)]:
            p,r=prior.receipt(profile);assert name not in selected and r['status']=='PASS'
            selected[name]=prior.inspect(comp,d,name,(ROOT/'src'/(name+'.hepta')).read_bytes(),r['source_sha256'],r['object_sha256'],n)
            if n:
                prev=selected['linux_lz4_supplied_scalar_v1'];assert [prev['source_sha256'],prev['object_sha256']]==r['provider_source_and_object']
            additional[profile]=dict(receipt=str(p.relative_to(ROOT)),sha256=sha(p.read_bytes()),scope=r['scope'],status=r['status'])
    syms={};edges=[]
    for name,r in selected.items():
        for e in r['exports']:assert e not in syms;syms[e]=name
        edges.extend((name,e) for e in r['recorded_relocations'])
    local=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    for r in base['external_provider_modules']:
        for e in r['exports']:assert e not in syms;syms[e]=r['module']
    assert all(e in syms for _,e in edges);assert (len(selected),local,len(syms),len(edges),len(new))==(165,599,609,328,590)
    p=ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v10-20261224/report.json';a=json.loads(p.read_text());assert len(a['objects'])==166 and a['unique_exports']==603 and a['inventory_sha256']==sha(PREVIOUS.read_bytes())
    assert {r['module']:r['object_sha256'] for r in a['objects']}=={r['module']:r['object_sha256'] for r in base['selected_modules']+base['external_provider_modules']}
    q=dict(base);q.update(schema='heptakernel.ordinary-lib-post-v8-inventory.v22',scope='Static 165 local selected ordinary modules + 4 exact external providers. Frozen actual166 graph retained; three new supplied LZ4 arithmetic/prefix/raw-bound candidates independently verified, no actual full169 aggregate, no actual compression/decompression/pointers/allocation or kernel.',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),selected_modules=sorted(selected.values(),key=lambda r:r['module']),modules=len(selected),unique_symbols=local,combined_graph_modules=len(selected)+len(base['external_provider_modules']),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),new_ordinary_this_line=len(new),added_local_exact_graph_receipts=additional,actual_166_link=str(p.relative_to(ROOT)),actual_166_link_sha256=sha(p.read_bytes()),lz4_full_compress_decompress_and_allocation='HOLD',raw_64_lz4_alias_not_valid_allocation_bound=True)
    return q
def main():
    p=argparse.ArgumentParser()
    for n in ('swab-source','compiler','crc16','crc32le','crc32extra'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source,a.compiler,a.crc16,a.crc32le,a.crc32extra),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
