#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/inverse/refusal controls; no HIA compiler or privileged call."""
import copy,json,re,subprocess,sys,unittest
from pathlib import Path
from unittest.mock import patch
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_directory_workspace327_owner_v2_alias_retire as author
import directory_workspace327_owner_v2_alias_retire_build_support as native
class SourceTests(unittest.TestCase):
    def test_instruction_result_names_are_unique_per_function(self):
        for name,body in author.functions(author.SOURCE.read_text()).items():
            values=re.findall(r'(?m)^  ([A-Za-z0-9_]+):[^=\n]+ = ',body)
            with self.subTest(function=name):
                self.assertEqual(len(values),len(set(values)))
    def test_all_original_inputs_and_complete_helper_inverses(self):
        result=author.check()
        self.assertEqual(len(result['provenance']['frozen_inputs']),8)
        self.assertEqual(len(result['provenance']['unchanged_activation_helpers']),10)
        self.assertEqual(len(result['provenance']['complete_derived_function_inverses']),2)
        original=author.functions(author.ACTIVATION.read_text())
        derived=author.functions(author.SOURCE.read_text())
        self.assertEqual(len(derived),16)
        for suffix in author.KEPT:
            self.assertEqual(author.rename(derived['d327ar_'+suffix],True),original['dwa327_'+suffix])
    def test_original_input_change_is_refused(self):
        original=Path.read_bytes
        def changed(path):
            raw=original(path)
            return raw+b' ' if path==author.ACTIVATION else raw
        with patch.object(Path,'read_bytes',changed):
            with self.assertRaisesRegex(ValueError,'Pinned source'):author.check()
    def test_actual_value_cas_and_complete_postcheck_bound(self):
        source=author.SOURCE.read_text();abi=json.loads(author.ABI.read_bytes())
        bodies=author.functions(source)
        changes=[
            ('d327ar_install','x86.atomic.cmpxchg64(address,expected,zero)','x86.atomic.cmpxchg64(address,zero,zero)'),
            ('d327ar_install','branch committed loop(er,eb,ec,next) poison(er)','branch committed loop(er,eb,ec,next) done()'),
            ('d327ar_install','branch complete done() poison(vr)','branch complete done() done()'),
            ('d327ar_post','{"value":3072}','{"value":3071}'),
            ('d327ar_fixed_absent','{"value":1896}','{"value":1895}'),
            ('d327ar_tables','{"value":1557}','{"value":1556}'),
            ('f0','branch still_current install(cr,cb,cc) stale()','branch still_current install(cr,cb,cc) install(cr,cb,cc)'),
            ('d327ar_same_current','valid:bool = bool.and(same,monotone)','valid:bool = bool.or(same,monotone)')]
        for name,old,new in changes:
            self.assertEqual(bodies[name].count(old),1)
            mutated=source.replace(bodies[name],bodies[name].replace(old,new,1),1)
            with self.subTest(function=name):
                with self.assertRaises(ValueError):author.verify_bytes(mutated,abi)
    def test_partial_commit_contract_is_fail_stop(self):
        contract=author.check();commit=contract['commit']
        self.assertEqual(contract['statuses']['poisoned_commit'],13)
        self.assertTrue(commit['successful_prefix_may_remain_retired_on_failure'])
        self.assertTrue(commit['no_rollback_or_reinstallation_of_aliases'])
        self.assertTrue(commit['status13_requires_fail_stop_and_forbids_phase_advance_activation_or_lease'])
        self.assertEqual((commit['payload_writes'],commit['workspace_mapping_installations'],commit['owner_or_claim_record_writes']),(0,0,0))
        self.assertNotIn('rollback',author.SOURCE.read_text())
    def test_abi_rebinding_and_scope_inflation_are_refused(self):
        source=author.SOURCE.read_text();abi=author.check()
        changes=[('geometry','loader_alias_words',[1552,1556]),
            ('provenance','owner_v2_record_revalidated_inside_this_entry',True),
            ('scope','actual_privileged_execution_qualified',True)]
        for section,key,value in changes:
            changed=copy.deepcopy(abi);changed[section][key]=value
            with self.assertRaises(ValueError):author.verify_bytes(source,changed)
    def test_geometry_and_owner_format_boundary(self):
        result=author.check();geometry=result['geometry']
        self.assertEqual(geometry['workspace_and_guards_must_be_absent_words'],[1567,1896])
        self.assertEqual((geometry['each_table_bytes'],geometry['table_words'],geometry['workspace_pages']),(24576,3072,327))
        self.assertEqual(geometry['loader_frame_pool'],[12587008,67108864])
        self.assertEqual(result['provenance']['owner_v2_format'],'HKDDOM01')
        self.assertFalse(result['provenance']['legacy_HKUSR001_claim_synthesized'])
        self.assertFalse(result['provenance']['owner_v2_record_revalidated_inside_this_entry'])
    def test_source_inventory_contains_actual_author_and_loader_reads(self):
        declared=set(native.source_paths());opened=set();enabled=[True]
        def audit(event,args):
            if enabled[0] and event=='open' and args and isinstance(args[0],str):
                path=Path(args[0]).resolve()
                if path.is_relative_to(ROOT) and path.is_file():opened.add(path)
        sys.addaudithook(audit)
        try:native.source_binding()
        finally:enabled[0]=False
        self.assertEqual(opened-declared,set())
        for name in author.PINS:self.assertIn((ROOT/name).resolve(),opened)
        self.assertIn(native.kernel.LOCK,declared)
        self.assertIn(Path(native.kernel.__file__),declared)
    def test_optimized_author_and_builder_refused(self):
        for path in (Path(author.__file__),Path(native.__file__)):
            result=subprocess.run([sys.executable,'-I','-S','-B','-O',str(path),'--help'],capture_output=True,timeout=20)
            self.assertNotEqual(result.returncode,0)
            self.assertIn(b'assertions',result.stderr.lower())
if __name__=='__main__':unittest.main()
