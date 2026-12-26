#!/usr/bin/env python3
"""Pure read-only provenance audit; no compilation or host/kernel state access."""
import json, subprocess, sys, pathlib, hashlib
from collections import Counter
base=pathlib.Path(__file__).resolve().parents[2]
upstream='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
evidence_head='7ed65c7c501313a7b274a483d62cb0114f707eb3'
def tree(repo,head,*paths):
    rows=subprocess.check_output(['git','-C',str(repo),'ls-tree','-r',head,'--',*paths],text=True)
    return {line.split('\t',1)[1]:line.split()[2] for line in rows.splitlines()}
def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
u=tree(sys.argv[1], upstream,'lib/math','lib/tests/overflow_kunit.c','lib/tests/bitops_kunit.c')
remote=tree(base,evidence_head,'validation')
pins={}
def receipt(d,f='receipt.json'):
    p='validation/'+d+'-20261224/'+f
    raw=(base/p).read_bytes()
    assert blob(raw)==remote[p],p
    pins[p]=remote[p]
    return json.loads(raw)
coverage=receipt('native-linux-math-closure-v15','coverage.json')
stock=receipt('native-linux-upstream-kunit-body-ordinary')
div=receipt('native-linux-upstream-div-math-vectors')
wide_loop=receipt('native-linux-upstream-wide-loop-body-ordinary')
assert wide_loop['original_test_blob']==u['lib/math/test_mul_u64_u64_div_u64.c']
assert sum(sum(x['observed']) for x in wide_loop['results'] if not x['wrong_expected'])==1232
assert wide_loop['wrong_expected_profiles']==3
ov=receipt('native-linux-upstream-overflow-body-ordinary')
typ=receipt('native-linux-upstream-overflow-type-body-ordinary')
same=receipt('native-linux-upstream-same-type-body-ordinary')
count=receipt('native-linux-upstream-count-order-body-ordinary')
ident=receipt('native-linux-ordinary-math-v23-cold','identity-diff.json')
build=receipt('native-linux-ordinary-math-v23-cold','receipt1.json')
assert build==receipt('native-linux-ordinary-math-v23-cold','receipt2.json')
receipt('native-linux-ordinary-math-v23-cold','source-lock.json')
rows={r['path']:{**r,'status':'PARTIAL_ORDINARY_NUMERICAL_PROJECTION'} for r in coverage['implementation_files']}
assert len(rows)==11
for name,val in stock['upstream_test_blobs'].items():
    p='lib/math/tests/'+name+'_kunit.c'
    rows[p]={'path':p,'blob':val,'status':'ORIGINAL_SELECTED_NUMERICAL_TEST_BODY_ACTUAL','scope':stock['scope']}
for name,val in div['upstream_test_blobs'].items():
    p='lib/math/'+name
    rows[p]={'path':p,'blob':val,'status':('ORIGINAL_PURE_DIVISION_BODY_ACTUAL' if name=='test_div64.c' else 'ORIGINAL_WIDE_NUMERIC_COMPARISON_LOOP_ACTUAL'),'scope':div['scope'] if name=='test_div64.c' else wide_loop['scope']}
for p,h in u.items():
    if not p.startswith('lib/math/') or p in rows:continue
    status='HOLD_ORIGINAL_STATEFUL_PRIME_TEST' if p.endswith('prime_numbers_kunit.c') else 'HOLD_ORIGINAL_BUILD_OR_STATE_SUPPORT'
    rows[p]={'path':p,'blob':h,'status':status}
assert len(rows)==24
assert set(rows)=={p for p in u if p.startswith('lib/math/')}
for p,r in rows.items():assert r['blob']==u[p],p
assert ov['upstream_test_blob']==typ['original_test_blob']==same['original_test_blob']==u['lib/tests/overflow_kunit.c']
assert count['original_bitops_kunit_blob']==u['lib/tests/bitops_kunit.c']
static={}
for side in ('forward','reverse'):
    x=receipt('native-linux-ordinary-math-v23-cold','static-'+side+'.json')
    assert x['actual_export_wrappers']==len(x['actual_exports'])==221
    bounds=[3*(v['conservative_call_stack_bytes']+8)+4096 for v in x['actual_exports'].values()]
    assert max(bounds)==16360 and all(v<=16384 for v in bounds)
    static[side]={'exports':len(bounds),'original_gate_max_bytes':max(bounds),'hold':0,'elf_sha256':x['library_sha256']}
result={'upstream_commit':upstream,'evidence_head':evidence_head,'receipt_blobs':pins,'original_math_tree':sorted(rows.values(),key=lambda x:x['path']),'inventory_counts':dict(Counter(x['status'] for x in rows.values())),'production_replaced_implementation_files':0,'implementation_files_with_some_ordinary_candidate':11,'external_stock_tests':[{'path':'lib/tests/overflow_kunit.c','blob':u['lib/tests/overflow_kunit.c'],'actual_selected_bodies':['overflow arithmetic/shift','overflows_type','castable_to_type','same_type'],'excluded':'other original pointer, allocation, size and state-related sections'},{'path':'lib/tests/bitops_kunit.c','blob':u['lib/tests/bitops_kunit.c'],'actual_selected_bodies':['test_get_count_order','test_get_count_order_long'],'excluded':'four mutating bit operations bodies'}],'selected_v23_ordinary_static':static,'v22_v23_identity':{k:ident[k] for k in ('unchanged_abi_signatures','unchanged_complete_export_records','unchanged_selected_source_object_rows','actual_relocations','v22_actual_combined312_remains_immutable_historical')},'mandatory_open_gates':coverage['mandatory_open_gates'],'scope':'Existing local user-space numeric evidence index, no new native executions; actual kernel framework, production replacement, stateful prime, full builds and architectures not proven. Original library files remain partial coverage, not whole-file rewritten.'}
print(json.dumps(result,indent=2,sort_keys=True))
