#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact pinned suite denominator; ordinary host operation-shape evidence only."""
from linux_string_native_v1 import ROOT,sha,run
from linux_strnlen_early_nul_native_v1 import REV,KUNIT_BLOB,KUNIT_SHA
import argparse,json,hashlib,re
from pathlib import Path
assert __debug__
OUT=ROOT/'compatibility/native-linux-string-kunit-shape-coverage-v1.json'
def generate(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB
    case_names=re.findall(rb'KUNIT_CASE\((string_(?:test|bench)_\w+)\)',raw);names=[x.decode() for x in case_names];assert len(names)==28 and len(set(names))==28
    profiles=('memset-kunit-ordinary-shape','string-kunit-ordinary-shape','strnlen-early-nul','string-compare-early-stop','string-search-early-stop','sized-strscpy-early-nul','strends-values','string-array-values')
    receipts={}
    for p in profiles:
        rp=ROOT/'validation'/f'native-linux-{p}-v1-20261224'/'report.json';r=json.loads(rp.read_text());assert r['status']=='PASS' and r['original_kunit_git_blob']==KUNIT_BLOB and r['original_KUnit_runtime']=='NOT_RUN' and r['production_symbols_replaced']==0
        receipts[p]=dict(path=str(rp.relative_to(ROOT)),sha256=sha(rp.read_bytes()),receipt=r)
    rows=[]
    def add(name,profile,operations,shape_c,detail='exact pinned host ordinary operation shape'):
        rows.append(dict(upstream_case='string_test_'+name,scope='HOST_OPERATION_SHAPE_PASS_ONLY',operations=operations,original_C_comparisons=shape_c,receipt=receipts[profile]['path'],receipt_sha256=receipts[profile]['sha256'],detail=detail))
    for width in (16,32,64):
        p='memset-kunit-ordinary-shape';r=receipts[p]['receipt'];n=r['counts'][f'memset{width}'];assert n==65536;add(f'memset{width}',p,n,2*n)
    p='string-kunit-ordinary-shape';r=receipts[p]['receipt'];c=r['kunit_shape_rows'];assert sum(c.values())==6249
    for name in ('strlen','strchr','strrchr'):add(name,p,c[name],3*c[name])
    add('strspn',p,c['strspn']+c['strcspn'],3*(c['strspn']+c['strcspn']))
    assert c['strcmp']==10 and c['strcasecmp']==8
    add('strcmp',p,7,21);add('strcmp_long_strings',p,3,9);add('strcasecmp',p,5,15);add('strcasecmp_long_strings',p,3,9)
    for n in ('strcat','strncat','strlcat'):add(n,p,c[n],2*c[n])
    p='strnlen-early-nul';r=receipts[p]['receipt'];assert r['counts']['kunit_shaped_valid']==12336 and r['counts']['kunit_old_checked_extent_gap']==1290;add('strnlen',p,12336,37008,'new separate early-NUL candidate, 1290 old checked extent gaps; actual stock KUnit not run')
    p='string-compare-early-stop';r=receipts[p]['receipt'];assert r['counts']['strncmp']['kunit_shape']==12 and r['counts']['strncasecmp']['kunit_shape']==10;add('strncmp',p,7,21,'one old checked short-prefix gap proved; new separate early-stop');add('strncmp_long_strings',p,5,15);add('strncasecmp',p,5,15);add('strncasecmp_long_strings',p,5,15)
    p='string-search-early-stop';r=receipts[p]['receipt'];assert r['counts']['strnchr']['kunit_shape']==186 and r['counts']['strnchr']['kunit_old_gap']==0;add('strnchr',p,186,558,'old and new both pass original shape; additional early-hit gaps not KUnit')
    p='sized-strscpy-early-nul';r=receipts[p]['receipt'];assert r['counts']['scalar']['kunit_shape']==9 and r['counts']['pad']['kunit_shape']==16 and r['counts']['scalar']['kunit_old_gap']==3 and r['counts']['pad']['kunit_old_gap']==6
    add('strscpy',p,25,75,'9 scalar return shapes +16 exact padded macro shapes in host scalar C, 3 direct and 6 padded scalar prerequisite extent refusals; no claim of actual compile-time strscpy specialization or word/DCACHE')
    p='strends-values';assert receipts[p]['receipt']['kunit_shape_rows']==8;add('strends',p,8,24)
    p='string-array-values';assert receipts[p]['receipt']['kunit_shape_rows']==8;add('strtomem',p,4,12,'exact macro fixed C arrays; kernel annotation checks shimmed; original final call unpadded despite comment');add('memtostr',p,4,12,'exact macro fixed C arrays; actual constant size checks, kernel annotation checks shimmed')
    assert {r['upstream_case'] for r in rows}=={n for n in names if n.startswith('string_test_')}
    for n in names:
        if n.startswith('string_bench_'):rows.append(dict(upstream_case=n,scope='BENCHMARK_HOLD_NOT_RUN',operations=0,original_C_comparisons=0,detail='no original kernel benchmark or performance claim'))
    assert len(rows)==len(names)==28
    table={r['upstream_case']:r for r in rows};operations=sum(r['operations'] for r in rows);c=sum(r['original_C_comparisons'] for r in rows);assert (operations,c)==(215442,449703)
    return dict(schema='heptakernel.ordinary-string-kunit-shape-coverage.v1',linux_revision=REV,original_kunit_path='lib/tests/string_kunit.c',original_kunit_git_blob=KUNIT_BLOB,original_kunit_sha256=KUNIT_SHA,upstream_registered_cases=28,nonbenchmark_cases=24,nonbenchmark_host_operation_shape_cases=24,benchmarks_HOLD=4,ordinary_host_operations=operations,shape_original_C_comparisons=c,direct_old_checked_extent_gaps_in_host_shape=1290+1+3,padded_macro_old_scalar_prerequisite_gaps=6,stock_KUnit_runtime_cases_run=0,stock_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux_acceptance='HOLD',case_rows=[table[n] for n in names])
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.linux),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
