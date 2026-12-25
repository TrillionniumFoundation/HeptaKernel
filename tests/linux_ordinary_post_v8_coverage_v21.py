#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Selected ordinary local+external CRC and fixed numeric values, static after actual156."""
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA
from linux_string_move_native_v1 import native
import linux_ordinary_post_v8_coverage_v20 as prior
import argparse,json,re,tempfile,shutil,os,hashlib
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v20.json';OUT=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v21.json'
def receipt(name):
    p=ROOT/'validation'/('native-linux-'+name+'-20261224')/'report.json'
    return p,json.loads(p.read_text())
def inspect(comp,d,name,raw,s,o,n):
    obj=native(comp,raw);assert sha(raw)==s and sha(obj)==o,name
    f=d/(name+'.o');f.write_bytes(obj)
    imports=sorted(set(re.findall(r'^import (\w+)\(',raw.decode(),re.M)))
    exports=sorted(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))
    rel=run('readelf','-Wr',str(f)).decode();targets=re.findall(r'R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4',rel)
    assert len(targets)==n==len(re.findall(r'\bR_X86_64_\w+',rel)) and set(targets)==set(imports)
    f.unlink()
    return dict(module=name,source_sha256=s,object_sha256=o,exports=exports,imports=imports,recorded_relocations=targets)
def generate(swab,comp,crc16,crc32le,crc32extra):
    base=prior.generate(swab,comp);assert base==json.loads(PREVIOUS.read_text())
    assert sha(comp.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    selected={r['module']:r for r in base['selected_modules']};external=list(base['external_provider_modules']);additional={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        names=[('scanf-numeric-literal-values-v1','linux_scanf_numeric_literal_values_v1',7),('scanf-numeric-narrow-values-v1','linux_scanf_numeric_narrow_values_v1',3),('crc8-supplied-values-v1','linux_crc8_supplied_values_v1',0),('crc47-supplied-values-v1','linux_crc47_supplied_values_v1',0),('crc16-supplied-values-v1','linux_crc16_supplied_values_v1',2),('crc32-supplied-values-v1','linux_crc32_supplied_values_v1',3),('crc-t10dif-supplied-values-v1','linux_crc_t10dif_supplied_values_v1',0)]
        for profile,name,n in names:
            p,r=receipt(profile);assert name not in selected
            selected[name]=inspect(comp,d,name,(ROOT/'src'/(name+'.hepta')).read_bytes(),r['source_sha256'],r.get('object_sha256',r.get('native_object_sha256')),n)
            additional[profile]=dict(receipt=str(p.relative_to(ROOT)),sha256=sha(p.read_bytes()),scope=r['scope'],status=r['status'])
        p,r=receipt('crc16-supplied-values-v1');p2,r2=receipt('crc32-supplied-values-v1')
        p16=['22f12536047d26305ea7fe13584d01827b393d59',*r['provider_source_and_object']]
        for source,name,pin,commit,pr in [(crc16,'linux_crc16_byte_values_v1',p16,r['provider_commit'],434),(crc32le,'linux_blk_crc32_le_byte_scalar_v1',r2['provider_pins']['linux_blk_crc32_le_byte_scalar_v1'],r2['fixed_provider_commit'],440),(crc32extra,'linux_crc32_be_c_byte_values_v1',r2['provider_pins']['linux_crc32_be_c_byte_values_v1'],r2['fixed_provider_commit'],440)]:
            raw=source.read_bytes();assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==pin[0]
            v=inspect(comp,d,name,raw,pin[1],pin[2],0)
            v.update(source_external=True,canonical_provider=dict(pr=pr,commit=commit,path='src/'+name+'.hepta',git_blob=pin[0],source_sha256=pin[1],object_sha256=pin[2],not_counted_as_new_local_export=True))
            external.append(v)
    alts=list(base['additional_mutually_exclusive_variants'])
    p,r=receipt('scanf-numeric-literal-stack-alt-v1');name='linux_scanf_numeric_literal_stack_alt_v1';old='linux_scanf_numeric_literal_values_v1';raw=(ROOT/'src'/(name+'.hepta')).read_bytes()
    assert sha(raw)==r['source_sha256'] and sha(native(comp,raw))==r['object_sha256'];ex=sorted(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','));assert ex==selected[old]['exports']
    alts.append(dict(module=name,alternative_to=old,same_exports=ex,source_sha256=r['source_sha256'],object_sha256=r['object_sha256'],receipt=str(p.relative_to(ROOT)),receipt_sha256=sha(p.read_bytes()),select_one_provider_only=True,excluded_from_unique_and_selected_counts=True))
    syms={};edges=[]
    for name,r in selected.items():
        assert sha((ROOT/'src'/(name+'.hepta')).read_bytes())==r['source_sha256']
        for e in r['exports']:assert e not in syms;syms[e]=name
        edges.extend((name,e) for e in r['recorded_relocations'])
    local=len(syms);new=set(syms)-set(base['existing_main'])-set(base['cross_pr_math_provider_excluded_from_new_count'])
    for r in external:
        for e in r['exports']:assert e not in syms;syms[e]=r['module']
    assert all(e in syms for _,e in edges);assert (len(selected),len(external),local,len(syms),len(edges),len(new))==(162,4,593,603,327,584),(len(selected),len(external),local,len(syms),len(edges),len(new))
    actual=ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v9-20261224/report.json';a=json.loads(actual.read_text());assert len(a['objects'])==156 and a['unique_exports']==584 and a['inventory_sha256']==sha(PREVIOUS.read_bytes())
    assert {r['module']:r['object_sha256'] for r in a['objects']}=={r['module']:r['object_sha256'] for r in base['selected_modules']+base['external_provider_modules']}
    q=dict(base)
    q.update(schema='heptakernel.ordinary-lib-post-v8-inventory.v21',scope='Static 162 local selected ordinary modules and 4 exact external providers. Actual fixed156 separately verified; newly selected seven local and three external objects independently recompiled and provider source/obj locked but complete selected166 aggregate NOT_RUN. Excludes same-name alternatives, actual kernel and production.',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),selected_modules=sorted(selected.values(),key=lambda r:r['module']),external_provider_modules=external,modules=len(selected),unique_symbols=local,combined_graph_modules=len(selected)+len(external),combined_graph_unique_symbols=len(syms),recorded_relocations=len(edges),new_ordinary_this_line=len(new),added_local_exact_graph_receipts=additional,additional_mutually_exclusive_variants=alts,actual_156_link=str(actual.relative_to(ROOT)),actual_156_link_sha256=sha(actual.read_bytes()),original_function_coverage_not_unique_export_count=True,cross_lane_original_semantics=['CRC4 root supplied scalar is a narrower separate candidate of the prior #440 CRC4 scalar; zero-count seed domain differs. Independent exports not new original-function coverage.','CRC7/CRC8 earlier #440 byte scalars not counted as new original functions; new generic supplied buffer and CRC8 tables independently verified.','CRC16 IBM #440 byte earlier; generic whole buffers independent; inline A001 step not a new original byte function.','CRC32 LE earlier #440 fixed shorter raw/complemented special wrapper; this is independent generic buffer, byte providers external exact and not new local original coverage.','CRC16 CCITT/ITU-T and CRC32 LE/BE/C actual previously verified external byte symbols counted as external providers, not new original function coverage.','Scan literal and narrow exports are bounded numeric projections of original vsscanf; not two whole original functions.'])
    return q
def main():
    p=argparse.ArgumentParser()
    for n in ('swab-source','compiler','crc16','crc32le','crc32extra'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.swab_source,a.compiler,a.crc16,a.crc32le,a.crc32extra),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
