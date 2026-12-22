#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/admission controls only; no compiler, gate, native subject or guest."""
from __future__ import annotations
import json,subprocess,sys,types,unittest
from pathlib import Path
from unittest.mock import patch
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_claim_retirement_build_support as native
import directory_workspace327_claim_retirement_runtime_support as runtime
import author_directory_workspace327_claim_retirement_reference as model_author
import author_directory_workspace327_claim_retirement_runtime as adapter
class SourceTests(unittest.TestCase):
    def test_complete_eight_object_interface(self):
        row=native.composition(native.LINK_ORDER)
        self.assertEqual((row['objects'],row['records'],row['relocations'],row['export_count'],row['metadata_bytes']),(8,22,8,15,7296))
        self.assertEqual(native.ROLE_IMPORT_SITES['retirement'],['native_directory_workspace327_mapping_check'])
    def test_explicit_owner_v2_complete_source_and_unchanged_exports(self):
        binding=native.owner_v2.source_binding()
        self.assertTrue(binding['exact_reversible_two_helper_projection'])
        self.assertEqual(native.ROLE_RECORDS['domain_owner'],native.initial.ROLE_RECORDS['domain_owner'])
        self.assertNotEqual(native.ROLE_SOURCES['domain_owner'],native.initial.ROLE_SOURCES['domain_owner'])
    def test_complete_generic_gate_stack_and_text_functions(self):
        binding=native.source_binding()
        self.assertEqual(len(binding['preserved_generic_functions']),13)
        self.assertTrue(all(r['whole_function_byte_identical'] for r in binding['preserved_generic_functions'].values()))
    def test_no_missing_or_duplicate_role_composition(self):
        for roles in (native.LINK_ORDER[:-1],native.LINK_ORDER+('e820',),tuple(reversed(native.LINK_ORDER))):
            with self.assertRaises(AssertionError):native.composition(roles)
    def test_seven_model_function_inverses(self):
        proof=model_author.check()
        self.assertEqual(len(proof['whole_function_inverses']),7)
        self.assertTrue(all(r['complete_inverse_equal'] for r in proof['whole_function_inverses'].values()))
        model=runtime.model
        self.assertEqual((model.WORKSPACE_AFTER,model.GUARD_WORDS,model.SNAPSHOT_AT),(1895,(1567,1895),256))
        header=model.canonical_header()
        self.assertEqual(tuple(model.u64(header,i*8) for i in (15,16,18,22)),(0x767000,1339392,327,1895))
    def test_changed_model_byte_refused(self):
        raw=model_author.DESTINATION.read_text()
        bad=raw.replace('WORKSPACE_FIRST,WORKSPACE_AFTER=1568,1895','WORKSPACE_FIRST,WORKSPACE_AFTER=1568,1824',1)
        self.assertNotEqual(raw,bad)
        with self.assertRaises(AssertionError):model_author.check_bytes(bad)
    def test_complete_guard_loader_and_saved_runner_inverses(self):
        proof=adapter.check()
        self.assertEqual(len(proof['complete_retained_definitions']),12)
        self.assertTrue(all(r['complete_inverse_equal'] for r in proof['complete_retained_definitions'].values()))
        self.assertTrue(proof['runner']['complete_file_inverse'])
    def test_changed_loaded_text_check_refused(self):
        raw=adapter.DESTINATION.read_text();runner=adapter.RUNNER.read_text()
        old="assert C.string_at(self.base+self.section['address'],self.section['size'])==self.section['data']"
        self.assertIn(old,raw)
        with self.assertRaises(AssertionError):adapter.check_bytes(raw.replace(old,'assert True',1),runner)
    def test_old_graph_saved_counts_refused(self):
        raw=adapter.RUNNER.read_text();self.assertIn('==(34,6)',raw)
        with self.assertRaises(AssertionError):adapter.check_bytes(adapter.DESTINATION.read_text(),raw.replace('==(34,6)','==(29,5)',1))
    def test_model_module_rebinding_refused(self):
        alternate=types.ModuleType('retirement_alternate')
        alternate.__dict__.update(vars(runtime.model))
        alternate.predict=lambda *a,**k:None
        with patch.object(runtime.cases,'model',alternate):
            with self.assertRaises(AssertionError):runtime.function_bindings()
        runtime.function_bindings()
    def test_expected_function_rebinding_refused(self):
        with patch.object(runtime.cases,'expected',lambda value:None):
            with self.assertRaises(AssertionError):runtime.function_bindings()
    def test_closed_sources_include_full_new_observer_and_original_models(self):
        paths=runtime.source_paths();self.assertEqual(len(paths),len(set(paths)))
        for path in (Path(native.__file__),Path(runtime.__file__),model_author.ORIGINAL,adapter.BASE,adapter.BASE_RUNNER,adapter.RUNNER):
            self.assertIn(path.resolve(),paths)
        self.assertTrue(all(p.is_file() for p in paths))
        self.assertEqual(runtime.EXPECTED_CASES,2401)
        self.assertEqual(sum(runtime.EXPECTED_ENTRIES.values()),2401)
    def test_source_inventory_contains_all_original_author_inputs(self):
        paths=set(native.source_paths())
        for spec in native.initial.author.SPECS.values():self.assertIn(ROOT/spec['source'],paths)
        for pin in native.initial.author.ABI_PINS.values():self.assertIn(ROOT/pin['path'],paths)
    def test_optimized_entrypoints_refused_before_native(self):
        for path in (adapter.RUNNER,Path(model_author.__file__)):
            result=subprocess.run([sys.executable,'-I','-S','-B','-O',str(path),'--help'],
                cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            self.assertNotEqual(result.returncode,0)
            self.assertIn(b'assertions',result.stderr.lower())

    def test_actual_mapping_fixture_read_is_declared(self):
        declared=set(runtime.source_paths())
        fixture=(ROOT/'tests/default_task_workspace_mapping_cases.py').resolve()
        opened=set();enabled=[True]
        def audit(event,args):
            if enabled[0] and event=='open' and args and isinstance(args[0],str):
                path=Path(args[0]).resolve()
                if path.is_relative_to(ROOT):opened.add(path)
        sys.addaudithook(audit)
        try:
            proof=runtime.cases.fixture.verify_fixture_derivation()
        finally:enabled[0]=False
        self.assertEqual(len(proof),5)
        self.assertIn(fixture,opened)
        self.assertEqual(opened-declared,set())
        self.assertIn(fixture,opened-(declared-{fixture}))
    def test_isolated_namespace_module_aliases_are_bound(self):
        self.assertEqual(native.__name__,'directory_workspace327_claim_retirement_build_support')
        self.assertEqual(runtime.cases.__name__,'directory_workspace327_claim_retirement_cases')
        for name in runtime._ALIASES:
            with patch.object(runtime,name,types.ModuleType('wrong_namespace')):
                with self.assertRaises(AssertionError):runtime.function_bindings()
        runtime.function_bindings()
    def test_source_audit_refuses_library_loading_and_symbol_resolution(self):
        import directory_workspace327_claim_retirement_source_audit as audit
        active=[True];opened=set();writes=set();processes=[];loads=[]
        sys.addaudithook(audit.audit_hook(ROOT,ROOT/'build/audit-control',active,opened,writes,processes,loads))
        try:
            for loader in (audit.ctypes.CDLL,audit.ctypes.PyDLL):
                with self.assertRaisesRegex(RuntimeError,'foreign library'):
                    loader(None)
            with self.assertRaisesRegex(RuntimeError,'foreign library'):
                audit.ctypes.pythonapi['Py_GetVersion']
        finally:active[0]=False
        self.assertEqual([row['event'] for row in loads],['ctypes.dlopen','ctypes.dlopen','ctypes.dlsym'])
        self.assertEqual(processes,[])
    def test_source_audit_refuses_process_launch(self):
        import directory_workspace327_claim_retirement_source_audit as audit
        active=[True];opened=set();writes=set();processes=[];loads=[]
        sys.addaudithook(audit.audit_hook(ROOT,ROOT/'build/audit-control',active,opened,writes,processes,loads))
        command=[sys.executable,'-I','-S','-B','-c','raise SystemExit(73)']
        try:
            with self.assertRaisesRegex(RuntimeError,'subprocess launch'):
                subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        finally:active[0]=False
        self.assertEqual(len(processes),1)
        self.assertEqual(processes[0]['argv'],command)
        self.assertEqual(loads,[])
if __name__=='__main__':unittest.main()
