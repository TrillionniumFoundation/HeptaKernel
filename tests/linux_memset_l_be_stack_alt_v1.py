#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-ABI direct BE ordinary numeric byte-sequence alternative, exact old corpus."""
from linux_string_native_v1 import ROOT,sha
import linux_memset_l_be_values_native_v1 as prior
import argparse,sys,json,tempfile
from pathlib import Path
BASE=ROOT/'validation/native-linux-memset-l-be-values-v1-20261224/report.json';BASE_SHA='7b29a4949b10edef9758174770b84f163324063bd4e0e892da607791bca917f3'
SRC=ROOT/'src/linux_memset_l_be_stack_alt_v1.hepta';S='df794e6025f417756e41a3acd12bd08fe6c7e89de034c1df3e6be6eaacba9ed3';O='7770035e6a413a5837526843ac2dd0055c19cfe88d3b68fc385d21876595b10c'
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','sparc-root','qemu-sparc','qemu-sparc64','report'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();assert sha(BASE.read_bytes())==BASE_SHA and sha(SRC.read_bytes())==S
    old=json.loads(BASE.read_text());prior.SRC,prior.S,prior.O=SRC,S,O
    original_graph=prior.build_graph
    def graph(comp,rows,d,expected_exports,expected_imports,mutated=None):
        assert expected_exports==21 and expected_imports==2
        if mutated is not None:
            raw=SRC.read_bytes();needle=b'w_reverse:u64 = int.sub.wrap(w_mask,w_index)';assert raw.count(needle)==1
            mutated={SRC.stem:raw.replace(needle,b'w_reverse:u64 = bit.or(w_index,w_index)')}
        return original_graph(comp,rows,d,21,0,mutated)
    prior.build_graph=graph
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'alt.json';sys.argv=[sys.argv[0],'--compiler',str(a.compiler),'--sparc-root',str(a.sparc_root),'--qemu-sparc',str(a.qemu_sparc),'--qemu-sparc64',str(a.qemu_sparc64),'--report',str(path)]
        prior.main();q=json.loads(path.read_text())
    assert q['profiles']==old['profiles'] and q['native_actual_calls']==old['native_actual_calls'] and q['actual_original_C_calls']==old['actual_original_C_calls']
    for x,y in zip(old['orders'],q['orders']):
        assert x['actual_guard']==y['actual_guard'] and x['stream_sha256']==y['stream_sha256'] and x['invalid_no_write']==y['invalid_no_write']
        assert not x['static_stack']['entries']['native_linux_memset_l_be_values_v1']['old_16KiB_engineering_bound_pass']
        assert y['static_stack']['entries']['native_linux_memset_l_be_values_v1']['old_16KiB_engineering_bound_pass']
        assert y['static_stack']['engineering_pass']==21 and y['static_stack']['engineering_hold']==0
    q.update(overall_acceptance='PASS_ORDINARY_VALUE_AND_CONSERVATIVE_STACK_SCOPE',prior_typed_receipt_sha256=BASE_SHA,prior_typed_source_sha256=old['source_sha256'],prior_typed_object_sha256=old['object_sha256'],prior_typed_test_sha256=sha((ROOT/'tests/linux_memset_l_be_values_native_v1.py').read_bytes()),new_unique_export_count=0,same_ABI_mutually_exclusive=True,prior_own_typed_imports=2,alternate_own_imports=0,compiled_wrong_endian_own_object_mutant=q.pop('compiled_wrong_endian_provider'),scope='Explicit BE projection of anonymous copied u32/u64 word values, same-ABI standalone direct byte shifts, prior old typed provider intact co-linked but not called by alternate. All original actual BE C and previous typed HIA semantics, exact boundary/guard, preserved conservative gate now pass. No BE target HIA, real memory region, security erase, system, device or actual kernel.')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(q,sort_keys=True,indent=2)+'\n');print(q['orders'][0]['static_stack']['entries']['native_linux_memset_l_be_values_v1']['old_engineering_formula_bytes'])
if __name__=='__main__':main()
