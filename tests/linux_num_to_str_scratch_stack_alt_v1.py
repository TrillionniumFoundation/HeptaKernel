#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay unchanged exact value corpus for mutually exclusive non-nested scratch candidate."""
from linux_string_native_v1 import ROOT,sha
import linux_num_to_str_scratch_values_native_v1 as prior
import argparse,sys,json,tempfile
from pathlib import Path
BASE=ROOT/'validation/native-linux-num-to-str-scratch-v1-20261224/report.json'
BASE_SHA='8af0fe8395cf3c5fc1019adc544f6c49ea85c6aaebd2cc3a8ff4b360d6a7d4b7'
SRC=ROOT/'src/linux_num_to_str_scratch_stack_alt_v1.hepta'
S='ddf1603943ac1c6f8e822272526d7c9a70c09b7d0943ad246671962895cf67e7'
O='97388c16f6da372a5f4caa8a33c20ffc305ce7cc31978e7f58da80194c9f716f'
def main():
    ap=argparse.ArgumentParser()
    for n in ('compiler','qemu-i386','report'):ap.add_argument('--'+n,type=Path,required=True)
    a=ap.parse_args();assert sha(BASE.read_bytes())==BASE_SHA
    old=json.loads(BASE.read_text());assert sha(prior.SRC.read_bytes())==prior.S and sha(SRC.read_bytes())==S
    prior.SRC,prior.S,prior.O=SRC,S,O
    original_graph=prior.build_graph
    def graph(comp,rows,d,expected_exports,expected_imports,mutated=None):
        assert expected_exports==9 and expected_imports==9
        return original_graph(comp,rows,d,9,5,mutated)
    prior.build_graph=graph
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp)/'candidate.json';sys.argv=[sys.argv[0],'--compiler',str(a.compiler),'--qemu-i386',str(a.qemu_i386),'--report',str(p)]
        prior.main()
        q=json.loads(p.read_text())
    assert q['profiles']==old['profiles'] and q['native_actual_calls']==old['native_actual_calls'] and q['prior_native_output_differential_calls']==old['prior_native_output_differential_calls']
    for x,y in zip(old['orders'],q['orders']):
        assert x['order']==y['order'] and x['stream_sha256']==y['stream_sha256'] and x['actual_guard']==y['actual_guard'] and x['invalid_no_write']==y['invalid_no_write'] and x['numeric_overflow_no_output']==y['numeric_overflow_no_output'] and y['graph']['native_import_relocations']==5
        for n in ('native_linux_num_to_str_scratch32_values_v1','native_linux_num_to_str_scratch64_values_v1'):
            assert not x['static_stack']['entries'][n]['old_16KiB_engineering_bound_pass']
            assert y['static_stack']['entries'][n]['old_16KiB_engineering_bound_pass'],y['static_stack']['entries'][n]
    q.update(scope='Standalone same-ABI structural candidate for two fixed anonymous explicit scratch decimal entries: direct checked numeric divide and pair rounded scratch loop, no imports in new object; unchanged originals in old provider graph still present and qualified independently. Same original C and prior native output/scratch/poison semantics; explicit caller buffers, not actual formatting/kernel. Old typed graph and old actual-stack PASS/conservative HOLD remain.',prior_typed_receipt_sha256=BASE_SHA,prior_typed_source_sha256=old['source_sha256'],prior_typed_object_sha256=old['object_sha256'],prior_typed_test_sha256=sha((ROOT/'tests/linux_num_to_str_scratch_values_native_v1.py').read_bytes()),same_ABI_mutually_exclusive=True,new_unique_export_count=0,selected_alternative_own_imports=0,prior_typed_own_relocations=4)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(q,sort_keys=True,indent=2)+'\n')
    print('both new engineering stack gates PASS', [q['orders'][0]['static_stack']['entries'][n]['old_engineering_formula_bytes'] for n in ('native_linux_num_to_str_scratch32_values_v1','native_linux_num_to_str_scratch64_values_v1')])
if __name__=='__main__':main()
