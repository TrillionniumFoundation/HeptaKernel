#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resource-gated actual 95 selected ordinary objects, dual chain smoke only."""
from linux_string_native_v1 import C,ROOT,COMPILER_SHA,sha,run
from linux_string_move_native_v1 import link
from linux_ordinary_graph_builder_v3 import build_graph
import linux_ordinary_post_v8_link_smoke_v4 as old
import linux_nls_singlebyte_native_v1 as single
import argparse,json,tempfile,shutil,os
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v8.json';ROSTER=ROOT/'tests/linux_reference/nls_source_roster_locked/singlebyte-roster-v8.json';CAP=20*(1<<20)
def measure(d,stages,label):
    n=sum(x.stat().st_blocks*512 for x in d.rglob('*'))+d.stat().st_blocks*512;stages[label]=n;assert n<=CAP,(label,n,CAP);assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000

def additional_refs(d):
    selected=json.loads(INV.read_text());previous=json.loads(old.INV.read_text());existing={r['module'] for r in previous['selected_modules']};new={r['module'] for r in selected['selected_modules']}-existing;assert len(new)==18;profiles=json.loads(ROSTER.read_text())['profiles'];result={}
    for n in sorted(new):
        tag=n.removeprefix('linux_nls_').removesuffix('_values_v1');p=profiles[tag];single.PAGES=p['reverse_pages'];raw=single.locked(single.BASE/p['filename'],p['source_sha256'],p['git_blob']);tables,reverse=single.read_tables(raw);x=next(i for i in range(128,256) if tables['charset2uni'][i]);q=d/tag;q.mkdir();refs,_,_=single.cbuild(q,raw);result[tag]=(tables,reverse,refs,x)
    return result

def smoke(f,refs,cprefs,newrefs,appendrefs,more):
    inv=json.loads(old.INV.read_text());names={sym for r in inv['selected_modules'] for sym in r['exports']};assert len(names)==255;past=old.smoke({n:f[n] for n in names},refs,cprefs,newrefs,appendrefs);more_names,obs=old.old.old.cp_smoke(f,more);assert len(more_names)==108 and names|more_names==set(f);return dict(all_unique_exports_exercised=len(f),total_native_calls=past['total_native_calls']+obs['native_calls'],old_77_smoke=past,new_codepage_smoke=obs,selected_original_C_comparisons=past['selected_original_C_comparisons']+obs['selected_original_c_comparisons'])
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    inv=json.loads(INV.read_text());rows=[dict(module=r['module'],source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes(),source_sha256=r['source_sha256'],object_sha256=r['object_sha256']) for r in inv['selected_modules']];stages={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);measure(d,stages,'initial');f,g=build_graph(comp,rows,d,363,184);measure(d,stages,'forward_complete');refs={}
        for name,module in (('ucs2',old.old.old.ucs2),('scalar',old.old.old.scalar),('stream',old.old.old.stream),('default',old.old.old.default)):
            pp=d/name;pp.mkdir();refs[name]=module.cbuild(pp)[0]
        cpd=d/'codepages';cpd.mkdir();cprefs=old.old.old.codepage_refs(cpd);nd=d/'new_codepages';nd.mkdir();newrefs=old.new_code_refs(nd);ad=d/'append';ad.mkdir();appendrefs=old.append.cbuild(ad)[0];md=d/'more';md.mkdir();more=additional_refs(md);measure(d,stages,'all_selected_reference_fixtures')
        r=smoke(f,refs,cprefs,newrefs,appendrefs,more);previous=json.loads((ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v4-20261224/report.json').read_text());assert r['old_77_smoke']==previous['forward_smoke']
        paths=[d/(x['module']+'.o') for x in rows];rso=link(d,list(reversed(paths)),'reverse-order.so');rso2=link(d,list(reversed(paths)),'reverse-order-replay.so');assert rso.read_bytes()==rso2.read_bytes();assert {l.split()[-1] for l in run('nm','-D','--defined-only',str(rso)).decode().splitlines()}==set(f);measure(d,stages,'reverse_complete')
        lib=C.CDLL(str(rso));rf={}
        for n,fn in f.items():func=getattr(lib,n);func.argtypes=fn.argtypes;func.restype=fn.restype;rf[n]=func
        rr=smoke(rf,refs,cprefs,newrefs,appendrefs,more);assert rr==r;measure(d,stages,'all_smoke_complete')
        report=dict(status='PASS',scope='actual selected 95 ordinary objects dual-order all export smoke only, not full original C corpus',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),frozen_roster_sha256=sha(ROSTER.read_bytes()),graph=g,forward_smoke=r,reverse_linked_sha256=sha(rso.read_bytes()),reverse_linked_bytes=rso.stat().st_size,reverse_duplicate_byte_identical=True,reverse_linked_relocations=0,reverse_smoke=rr,actual_both_link_orders_same_observations=True,old_77_smoke_identical=True,temporary_allocated_bytes_by_stage=stages,temporary_allocated_max_bytes=max(stages.values()),temporary_budget_bytes=CAP,complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(r,stages)
if __name__=='__main__':main()
