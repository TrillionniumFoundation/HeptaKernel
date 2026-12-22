#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source derivation, admission and saved-artifact controls; no kernel execution."""
from __future__ import annotations
import ast
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import test_disk_init_path_stat_root_current_stack_controls as owner

def function_text(raw,name):
    text=raw.decode();tree=ast.parse(text)
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
    return '\n'.join(text.splitlines()[node.lineno-1:node.end_lineno])

class DerivedCohortTests(unittest.TestCase):
    def test_complete_inverses_and_original_control_helpers(self):
        result=owner.author.check()
        self.assertEqual(result['expected_control_counts'],dict(syscall=57,fault=40))
        self.assertTrue(result['complete_control_source_inverses'])
        self.assertFalse(result['legacy_runtime_report'])
        for kind,original_path in owner.author.ORIGINALS.items():
            before=original_path.read_bytes();after=owner.author.OUTPUTS[kind].read_bytes()
            self.assertEqual(owner.author.transform(kind,before),after)
            names=['write_json','raw_at','changed_images','reject']
            if kind=='syscall':names+=['patch_symbol','policy_reject']
            for name in names:
                with self.subTest(kind=kind,function=name):
                    self.assertEqual(function_text(before,name),function_text(after,name))

    def test_actual_current_gates_precede_and_follow_controls(self):
        for kind,spec in owner.PROFILES.items():
            module=spec['module'];tree=ast.parse(Path(module.__file__).read_bytes())
            fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run_controls')
            calls=[n for n in ast.walk(fn) if isinstance(n,ast.Call)]
            current_calls=[n for n in calls if isinstance(n.func,ast.Attribute) and
                           isinstance(n.func.value,ast.Name) and n.func.value.id=='current' and
                           n.func.attr=='prerequisites']
            self.assertEqual(len(current_calls),2)
            self.assertFalse(any(isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name)
                                 and n.func.value.id=='runtime' for n in calls))
            control_calls=[n for n in calls if isinstance(n.func,ast.Attribute) and n.func.attr=='prove']
            self.assertEqual(len(control_calls),1)
            self.assertLess(min(n.lineno for n in current_calls),control_calls[0].lineno)
            self.assertGreater(max(n.lineno for n in current_calls),control_calls[0].lineno)
            self.assertEqual([a.arg for a in fn.args.args],['image_report','transport_report','output'])

    def test_current_syscall_controls_use_the_repaired_policy_namespace(self):
        module=owner.syscall_controls
        self.assertIs(module.policy_reject.__globals__['proof'],module.proof)
        self.assertIs(module.proof.prove.__globals__['load_policy'],module.proof.load_policy)
        self.assertIsNot(module.proof.load_policy,module.proof.original.load_policy)
        self.assertIn("namespace['POLICY'] = POLICY",function_text(Path(module.proof.__file__).read_bytes(),'load_policy'))

    def test_complete_original_source_tampering_is_refused(self):
        target=owner.author.ORIGINALS['fault'];read=Path.read_bytes
        def altered(path):
            raw=read(path)
            return raw+b'\n# changed\n' if path==target else raw
        with patch.object(Path,'read_bytes',altered),self.assertRaisesRegex(ValueError,'Pinned original control source changed'):
            owner.author.check()

    def test_complete_derived_source_tampering_is_refused(self):
        target=owner.author.OUTPUTS['syscall'];read=Path.read_bytes
        def altered(path):
            raw=read(path)
            return raw+b'\n# changed\n' if path==target else raw
        with patch.object(Path,'read_bytes',altered),self.assertRaisesRegex(ValueError,'Complete derived control source differs'):
            owner.author.check()

    def test_original_and_derived_sources_remain_in_snapshot_inventory(self):
        required={*owner.author.ORIGINALS.values(),*owner.author.OUTPUTS.values(),Path(owner.author.__file__).resolve()}
        for kind,spec in owner.PROFILES.items():
            paths=set(spec['module'].source_paths(**({'callback_kind':'native-dispatch'} if kind=='syscall' else {})))
            self.assertTrue(required<=paths)
        rows=owner.own_sources()
        self.assertIn(str(Path(owner.__file__).resolve().relative_to(owner.ROOT)),rows)
        self.assertIn(str(Path(__file__).resolve().relative_to(owner.ROOT)),rows)

    def preflight_refusal(self,kind,return_value=None):
        spec=owner.PROFILES[kind];module=spec['module']
        checker=module.proof if kind=='syscall' else module.fault
        with tempfile.TemporaryDirectory(prefix='current103-stack-gate-') as temporary:
            root=Path(temporary);image=root/'image.json';transport=root/'transport.json'
            image.write_text('{}\n');transport.write_text('{}\n');out=root/'controls'
            options={'side_effect':ValueError('strict current preflight refused')} if return_value is None else {'return_value':return_value}
            with patch.object(module.current,'prerequisites',**options) as gate,patch.object(checker,'prove') as proof:
                with self.assertRaises((ValueError,AssertionError)):
                    module.run_controls(image,transport,out)
                gate.assert_called_once_with(image,transport);proof.assert_not_called()
            report=json.loads((out/'report.json').read_bytes())
            self.assertEqual(report['status'],'FAIL')
            self.assertFalse(report.get('explicit_current103_prerequisites_verified',False))
            self.assertEqual(report.get('guest_executions',report.get('qemu_boots')),0)
            self.assertEqual(image.read_bytes(),b'{}\n');self.assertEqual(transport.read_bytes(),b'{}\n')

    def test_syscall_proof_is_not_entered_after_current_preflight_refusal(self):
        self.preflight_refusal('syscall')

    def test_fault_proof_is_not_entered_after_current_preflight_refusal(self):
        self.preflight_refusal('fault')

    def test_retained101_view_is_refused_before_either_positive_proof(self):
        for kind in owner.PROFILES:
            with self.subTest(kind=kind):
                self.preflight_refusal(kind,{'view':dict(native_object_count=101,retained_object_count=101,legacy_runtime_report=False)})

class ArtifactComparisonTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='current103-control-artifacts-')
        self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)

    def fixture(self,name,binary=bytes(range(64)),value=None):
        path=self.root/name;path.mkdir(exist_ok=True)
        (path/'fixture.bin').write_bytes(binary)
        owner.write_json(path/'proof.json',value or dict(synthetic_fixture=True,obligations=[3,4096]))
        records={n:owner.identity(path/n) for n in ('fixture.bin','proof.json')}
        owner.write_json(path/'artifacts.json',records)
        owner.write_json(path/'report.json',dict(output=str(path),synthetic_fixture=True,
            artifact=owner.identity(path/'artifacts.json'),proof=owner.identity(path/'proof.json')))
        return path

    def test_only_output_locations_and_dependent_receipts_are_normalized(self):
        before=dict(owner.comparison.__dict__)
        a,b=self.fixture('a'),self.fixture('b')
        self.assertEqual(owner.canonical_artifacts(a),owner.canonical_artifacts(b))
        self.assertEqual(owner.comparison.__dict__,before)
        self.assertIs(owner.canonical_artifacts.__code__,owner.comparison.canonical_artifacts.__code__)
        self.assertIsNot(owner.canonical_artifacts.__globals__,owner.comparison.canonical_artifacts.__globals__)

    def test_changed_binary_with_fresh_receipts_remains_different(self):
        a=self.fixture('a');b=self.fixture('b',binary=b'\xff'+bytes(range(1,64)))
        self.assertNotEqual(owner.canonical_artifacts(a),owner.canonical_artifacts(b))

    def test_changed_json_value_with_fresh_receipts_remains_different(self):
        a=self.fixture('a');b=self.fixture('b',value=dict(synthetic_fixture=True,obligations=[2,4096]))
        self.assertNotEqual(owner.canonical_artifacts(a),owner.canonical_artifacts(b))

    def test_extra_artifact_is_not_silently_dropped(self):
        a,b=self.fixture('a'),self.fixture('b');(b/'extra.bin').write_bytes(b'changed')
        self.assertNotEqual(owner.canonical_artifacts(a),owner.canonical_artifacts(b))

    def test_stale_internal_receipt_is_refused(self):
        path=self.fixture('a');report=json.loads((path/'report.json').read_bytes())
        report['proof']['sha256']='0'*64;owner.write_json(path/'report.json',report)
        with self.assertRaisesRegex(ValueError,'Stale internal artifact receipt'):
            owner.canonical_artifacts(path)

    def test_duplicate_json_keys_are_refused(self):
        path=self.fixture('a');(path/'proof.json').write_bytes(b'{"value":1,"value":2}')
        records={n:owner.identity(path/n) for n in ('fixture.bin','proof.json')}
        owner.write_json(path/'artifacts.json',records)
        owner.write_json(path/'report.json',dict(output=str(path),artifact=owner.identity(path/'artifacts.json')))
        with self.assertRaises(ValueError):owner.canonical_artifacts(path)

    def test_symlink_is_refused(self):
        path=self.fixture('a');(path/'alias.bin').symlink_to(path/'fixture.bin')
        with self.assertRaisesRegex(ValueError,'Symlink'):owner.canonical_artifacts(path)

class ScopeTests(unittest.TestCase):
    def test_saved_mode_refuses_extra_inputs_before_replay(self):
        with patch.object(owner,'verify') as replay,self.assertRaisesRegex(ValueError,'only its report'):
            owner.main(['--verify-only','unused.json','--profile','syscall'])
        replay.assert_not_called()

    def test_failed_saved_report_is_not_replayed(self):
        with tempfile.TemporaryDirectory(prefix='current103-failed-control-') as temporary:
            path=Path(temporary)/'report.json';owner.write_json(path,dict(schema=owner.SCHEMA,status='FAIL'))
            with patch.object(owner.syscall_controls,'run_controls') as run,self.assertRaisesRegex(ValueError,'completed'):
                owner.verify(path)
            run.assert_not_called()

    def test_runtime_promotion_is_refused(self):
        with tempfile.TemporaryDirectory(prefix='current103-control-scope-') as temporary:
            root=Path(temporary)
            report=dict(schema=owner.SCHEMA,status='PASS',profile='syscall',output=str(root),
                **dict.fromkeys(owner.FALSE_FLAGS,False),**dict.fromkeys(owner.ZERO_COUNTS,0))
            report['runtime_qualified']=True
            with self.assertRaisesRegex(ValueError,'Unsupported qualification'):
                owner.envelope(report,root/'report.json')

if __name__=='__main__':unittest.main()
