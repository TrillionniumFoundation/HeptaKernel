#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild two new same-ABI numerical-array candidates and replay exact old semantic/stack oracles."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/"compatibility/native-linux-priority-arrays-stack-alt-v1-input-lock.json"
LOCK_SHA="6d06a3fb318e23069baee03cfec2aa44f758d47324e28a547b45084654af4bdf"
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
OLD_SORT="20600a3fcbae3da75d2aaa7817daf5b9d7b1925030e7f9c92ab06a52766ee96e";OLD_SORT_OBJECT="f6cf137604e08112616b627241cea5e89a41ce182f8194399ea3305148717b63"
OLD_HEAP="4a4ffdac0782e5be0d1582fd7e87196baf66f04097fa002909cd17221b6495f3";OLD_HEAP_OBJECT="ca8f133ae9a05277415e093c8e4ca39739e7a9a0e0feea98a237b16abaf8e09e"
NEW_SORT="5d00c70c51b77cde2f99f2055e2af0eb161969f114e3c1005ef544cfc9a6ac09";NEW_SORT_OBJECT="26d50e74f7d1f6fd6076368fbc245493dfd378ebbf4078923115413c77eb0d57"
NEW_HEAP="ce5d645ae9bfef10c22b9a8af313f673f2c61c5e70513dd7759179e41038a6ea";NEW_HEAP_OBJECT="5e4c3139c47476c90f4e31534ac0d0f5d7acf0bfeb88e82aa0c1f7be0497db17"

def sha(b):return hashlib.sha256(b).hexdigest()
def replace(s,old,new,n=1):
    assert s.count(old)==n,(old,s.count(old),n)
    return s.replace(old,new)
def run(*a):
    p=subprocess.run([str(x) for x in a],capture_output=True)
    if p.returncode:raise RuntimeError(f"exit {p.returncode}: {p.stderr.decode(errors='replace')[:4000]}")
    return p.stdout

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",required=True,type=Path);p.add_argument("--report",required=True,type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    raw=LOCK.read_bytes();assert sha(raw)==LOCK_SHA;lock=json.loads(raw);assert len(lock["inputs"])==23
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for row in lock["inputs"]:
            src=(ROOT/row["path"]).resolve();assert src.is_relative_to(ROOT)
            b=src.read_bytes();assert (len(b),sha(b))==(row["bytes"],row["sha256"]),row["path"]
            dst=d/row["path"];dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(b)
        for author,key in [("author_linux_sort_s32_stack_alt_v1.py",NEW_SORT),("author_linux_min_heap_s32_stack_alt_v1.py",NEW_HEAP)]:
            assert run(sys.executable,d/"tools"/author,"--check").decode().strip()==key
        sortbase=d/"tests/linux_sort_s32_kunit_native_v1.py";s=sortbase.read_text()
        s=replace(s,OLD_SORT,NEW_SORT);s=replace(s,OLD_SORT_OBJECT,NEW_SORT_OBJECT)
        s=replace(s,"author_linux_sort_s32_values_v1.py","author_linux_sort_s32_stack_alt_v1.py",2)
        s=replace(s,"src/linux_sort_s32_values_v1.hepta","src/linux_sort_s32_stack_alt_v1.hepta")
        s=replace(s,'mask:u64 = const() {"value":2147483648}','l_128:u64 = const() {"value":128}')
        s=replace(s,'mask:u64 = const() {"value":0}','l_128:u64 = const() {"value":0}')
        heapbase=d/"tests/linux_min_heap_s32_values_native_v1.py";h=heapbase.read_text()
        h=replace(h,OLD_HEAP,NEW_HEAP);h=replace(h,OLD_HEAP_OBJECT,NEW_HEAP_OBJECT)
        h=replace(h,"src/linux_min_heap_s32_values_v1.hepta","src/linux_min_heap_s32_stack_alt_v1.hepta")
        h=replace(h,"select(start_start_minmode,start_start_lower,start_start_higher)","select(l_min,l_lower,l_higher)")
        h=replace(h,"select(start_start_minmode,start_start_higher,start_start_lower)","select(l_min,l_higher,l_lower)")
        stackbase=d/"tests/linux_priority_arrays_stack_v1.py";k=stackbase.read_text()
        for before,after in ((OLD_SORT,NEW_SORT),(OLD_SORT_OBJECT,NEW_SORT_OBJECT),(OLD_HEAP,NEW_HEAP),(OLD_HEAP_OBJECT,NEW_HEAP_OBJECT)):
            k=replace(k,before,after)
        k=replace(k,'"linux_sort_s32_values_v1":','"linux_sort_s32_stack_alt_v1":')
        k=replace(k,'"linux_min_heap_s32_values_v1":','"linux_min_heap_s32_stack_alt_v1":')
        k=replace(k,'allfn==18','allfn==16')
        entries=[("sort",sortbase,s,"validation/native-linux-sort-s32-kunit-v1-20261224/report.json"),("heap",heapbase,h,"validation/native-linux-min-heap-s32-values-v1-20261224/report.json"),("stack",stackbase,k,"validation/native-linux-priority-arrays-stack-v1-20261224/report.json")]
        actual={};proof={}
        for key,old,patched,baseline in entries:
            script=old.with_name(old.stem+"_alternate_replay.py");script.write_text(patched);result=d/(key+"-alternate.json")
            run(sys.executable,script,"--compiler",comp,"--report",result)
            before=json.loads((d/baseline).read_bytes());after=json.loads(result.read_bytes());actual[key]=(before,after)
            proof[key]={"baseline_receipt_sha256":sha((d/baseline).read_bytes()),"patched_runner_sha256":sha(script.read_bytes()),"alternate_receipt_sha256":sha(result.read_bytes())}
        sb,sa=actual['sort'];hb,ha=actual['heap'];kb,ka=actual['stack']
        def select(rows,fields):return [{k:x[k] for k in fields} for x in rows]
        assert select(sb['original_body_profiles'],['name','exit','transcript_sha256','calls','assertions'])==select(sa['original_body_profiles'],['name','exit','transcript_sha256','calls','assertions'])
        for key in ('rows','native_calls','original_C_safe_comparator_comparisons','transcript_sha256','native_only_invalid_no_write','native_only_trivial_no_access'):
            assert sb['generic_differential'][key]==sa['generic_differential'][key]
        assert sb['strict_original_C_UBSan']==sa['strict_original_C_UBSan'] and sb['compiled_wrong_sign']['actual_wrong_output']==sa['compiled_wrong_sign']['actual_wrong_output']
        proof['sort'].update({'original_profiles':6,'original_assertions_per_profile':1998,'same_generic_rows':sa['generic_differential']['rows'],'same_generic_transcript_sha256':sa['generic_differential']['transcript_sha256'],'strict_original_UBSan_failure_preserved':True,'wrong_sign_executed':True})
        assert select(hb['profiles'],['name','exit','transcript_sha256','transcript_bytes'])==select(ha['profiles'],['name','exit','transcript_sha256','transcript_bytes'])
        for key in ('additional_state_feedback_rows','additional_by_op','original_C_additional_calls','additional_transcript_sha256','invalid_no_write','original_body_calls_per_profile','original_body_assertions_per_profile','op_counts_per_profile'):
            assert hb[key]==ha[key],key
        assert hb['compiled_wrong_mode']['actual_root']==ha['compiled_wrong_mode']['actual_root']
        proof['heap'].update({'original_profiles':6,'original_assertions_per_profile':1344,'original_body_calls_per_profile':2976,'same_additional_rows':ha['additional_state_feedback_rows'],'same_additional_transcript_sha256':ha['additional_transcript_sha256'],'wrong_mode_executed':True})
        assert kb['status']==ka['status']=='ACTUAL_HOST_GUARD_PASS'
        old_entries={x['order']:x['static_analysis']['entries'] for x in kb['results']};new_entries={x['order']:x['static_analysis']['entries'] for x in ka['results']}
        for before,after in zip(kb['results'],ka['results']):
            assert before['ordinary_guard']==after['ordinary_guard'] and before['order']==after['order']
            assert before['static_analysis']['engineering_hold']==6 and after['static_analysis']['engineering_hold']==0 and after['static_analysis']['engineering_pass']==6
            assert set(before['static_analysis']['entries'])==set(after['static_analysis']['entries'])
            for name,bound in before['static_analysis']['entries'].items():
                assert after['static_analysis']['entries'][name]['native_SP_excursion_bound']<bound['native_SP_excursion_bound']
        proof['stack'].update({'actual_guard_profiles':2,'actual_guard_calls':24,'old_engineering_hold':6,'new_engineering_hold':0,'new_engineering_pass':6,'old_entries':old_entries,'new_entries':new_entries,'new_actual_library_hashes':[x['library_sha256'] for x in ka['results']]})
        out={'schema':'hepta-priority-arrays-same-abi-stack-alternate-v1','status':'PASS_INDEPENDENT_ORDINARY_ALTERNATE','input_lock_sha256':LOCK_SHA,'baseline_candidate':lock['baseline_candidate'],'baseline_stack_receipt_commit':lock['baseline_stack_receipt_commit'],'harness_preflight_history':'First alternate replay completed all three actual test entrypoints; outer receipt join then failed on a reversed JSON field name. Corrected the join field only and reran all three exact candidate tests.','old_sources_and_objects':{'sort':[OLD_SORT,OLD_SORT_OBJECT],'heap':[OLD_HEAP,OLD_HEAP_OBJECT]},'new_sources_and_objects':{'sort':[NEW_SORT,NEW_SORT_OBJECT],'heap':[NEW_HEAP,NEW_HEAP_OBJECT]},'replay':proof,'scope':'Exact old public-body, generic differential, malformed adapter and actual user-space guard corpora, baseline test scripts held immutable; temporary replay script substitutions only candidate source/object pins, author path, exact negative mutation anchors and frame denominator. New sources intentionally replace old same-named ABI providers only in isolated candidate, never co-link; no production, kernel, real allocator or driver. Independent conservative engineering formula now within 16KiB for all six ordinary exports, not complete kernel gate.'}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
        print(json.dumps({'status':out['status'],'sort_same_rows':proof['sort']['same_generic_rows'],'heap_same_rows':proof['heap']['same_additional_rows'],'actual_guard_calls':24,'engineering_pass':6,'engineering_hold':0}))
if __name__=="__main__":main()
