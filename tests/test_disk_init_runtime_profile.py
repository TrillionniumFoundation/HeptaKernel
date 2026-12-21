#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Profile routing, restoration, source binding and retained-oracle contracts.

The runner fixtures deliberately mock full build verification. They exercise
the real selection context and real script execution, but confer no native or
guest credit. Actual native and guest campaigns use the unchanged validators.
"""
from __future__ import annotations
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime profile contracts require Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import run_disk_init_runtime_consumer as runner
import disk_init_runtime_open_profile as model
import disk_init_owned_open_runtime_support as old
import disk_init_open_normalized_runtime_selection as selection
import test_x86_vfs_path_stat as graph


def packet(name,flags=2,pointer=0x600000):
    q=bytearray(224);q[128:]=graph.catalog()
    for offset,value in ((0,257),(24,(-100)&old.MASK),(32,pointer),(40,flags)):
        struct.pack_into('<Q',q,offset,value)
    return bytes(q),name.ljust(4096,b'\0'),graph.state_of(graph.occupied(0,False))


class ModelContracts(unittest.TestCase):
    def setUp(self):
        self.binding=selection.binding()
        self.original=old.expected_open

    def tearDown(self):
        self.assertFalse(selection.ACTIVE)
        self.assertEqual(selection.binding(),self.binding)
        self.assertIs(old.expected_open,self.original)

    def test_frozen_profile_keeps_original_function_and_all_three_roots(self):
        for name in (b'alpha\0',b'//beta\0',b'alpha/\0',b'missing/child\0'):
            args=packet(name)
            self.assertEqual(model.expected_open(*args),old.expected_open(*args))
        self.assertFalse(model.selected())
        self.assertTrue(model.binding()['original_native_open_owner_objects_reused'])

    def test_normalized_profile_changes_only_explicit_open_semantics(self):
        cases=((b'//beta\0',2,-95,0),(b'alpha/\0',2,-95,-20),
            (b'missing/child\0',2,-95,-2),(b'alpha\0',65536,-95,-20),
            (b'alpha\0',65600,-95,-22))
        for name,flags,before,after in cases:
            args=packet(name,flags)
            self.assertEqual(old.expected_open(*args)['signed_status'],before)
            with selection.selected():
                result=model.expected_open(*args)
                self.assertEqual(result['signed_status'],after)
                if after<0:self.assertEqual(result['after'],args)
                self.assertFalse(model.binding()['original_native_open_owner_objects_reused'])
                self.assertEqual(model.binding()['profile'],'normalized-open')
                self.assertFalse(model.binding()['flag_profile']['outside_profile_linux_errno_equivalence'])
            self.assertEqual(model.expected_open(*args)['signed_status'],before)

    def test_early_refusal_still_preserves_unreadable_user_and_canonical_roots(self):
        args=packet(b'',65600,1<<63)
        self.assertEqual(old.expected_open(*args)['signed_status'],-14)
        with selection.selected():
            result=model.expected_open(*args)
            self.assertEqual(result['signed_status'],-22)
            self.assertEqual(result['after'],args)

    def test_plans_and_complete_memory_function_remain_exact(self):
        self.assertIs(model.plan,old.plan)
        self.assertIs(model.user_program,old.user_program)
        self.assertIs(model._normalized_memory.__code__,old.expected.__code__)
        self.assertEqual(set(model._normalized_memory.__globals__),set(vars(old)))
        for name,value in vars(old).items():
            if name!='expected_open':self.assertIs(model._normalized_memory.__globals__[name],value)
        with selection.selected():
            self.assertIs(old.expected_open,self.original)
            self.assertTrue(model.binding()['retained_module_globals_unchanged'])

    def test_partial_provider_selection_is_not_an_oracle_switch(self):
        with mock.patch.dict(selection.ordinary.PROVIDERS,opening=(selection.normalized,'vfs_open_syscalls')):
            with self.assertRaises(AssertionError):model.selected()
        with mock.patch.object(selection.frame_candidate.frame,'ABI',selection.frame_candidate.ABI):
            with self.assertRaises(AssertionError):model.selected()

    def test_real_consumer_imports_the_explicit_facade(self):
        for name in ('test_disk_init_owned_open_frame.py','test_disk_init_owned_open_runtime.py'):
            source=(ROOT/'tests'/name).read_text()
            self.assertIn('import disk_init_runtime_open_profile as oracle',source)
            self.assertNotIn('import disk_init_owned_open_runtime_support as oracle',source)


class RunnerContracts(unittest.TestCase):
    def setUp(self):
        self.directory=tempfile.TemporaryDirectory(prefix='.runtime-profile-contract-',dir=ROOT/'tests')
        self.root=Path(self.directory.name)
        self.consumer=self.root/'consumer.py'
        self.make=self.root/'recipes.mk'
        self.inner=self.root/'runtime.json';self.inner.write_text('{}')
        self.outer=self.root/'profile.json';self.outer.write_text('{}')
        self.image=self.root/'image.elf';self.image.write_bytes(b'unit fixture, not executable')
        self.output=self.root/'output'
        self.built=dict(native=dict(linked_object_count=101),native_linked_object_count=101,
            executable=dict(image=runner.identity(self.image)),status='BUILT',runtime_qualified=False)
        self.wrapper=dict(runtime_report=runner.identity(self.inner),selection=selection.binding(),
            selected_open=dict(unit_fixture=True))
        self.events=[]
        self.make.write_text('\t$(disk_init_runtime_consumer) '+str(self.consumer.relative_to(ROOT))+
            ' --runtime-report "$(disk_init_runtime_report)" --output "unused"\n')
        self.make_patch=mock.patch.object(runner,'MAKEFILE',self.make);self.make_patch.start()
        def verified(path):
            self.events.append(('profile',selection.ACTIVE))
            self.assertFalse(selection.ACTIVE)
            self.assertEqual(Path(path),self.outer)
            return self.wrapper,self.built
        def retained(path):
            self.events.append(('runtime',selection.ACTIVE))
            self.assertEqual(Path(path),self.inner)
            return self.built
        self.profile_patch=mock.patch.object(runner.candidate,'verify',side_effect=verified);self.profile_patch.start()
        self.runtime_patch=mock.patch.object(runner.retained,'verify_runtime',side_effect=retained);self.runtime_patch.start()
        self.before_argv=sys.argv
        self.before_binding=selection.binding()

    def tearDown(self):
        self.runtime_patch.stop();self.profile_patch.stop();self.make_patch.stop()
        self.assertIs(sys.argv,self.before_argv)
        self.assertFalse(selection.ACTIVE)
        self.assertEqual(selection.binding(),self.before_binding)
        self.directory.cleanup()

    def script(self,active=True,extra='',finish=''):
        self.consumer.write_text(
            'import argparse,json\nfrom pathlib import Path\n'
            'import build_disk_init_runtime as runtime\n'
            'import disk_init_open_normalized_runtime_selection as selection\n'
            'p=argparse.ArgumentParser()\np.add_argument("--runtime-report",type=Path)\n'
            'p.add_argument("--native-report",type=Path)\np.add_argument("--providers-report",type=Path)\np.add_argument("--output",type=Path)\na=p.parse_args()\n'
            f'assert selection.ACTIVE is {active!r}\n'
            'runtime.verify_runtime(a.runtime_report)\n'+extra+'\n'
            'a.output.mkdir()\n(a.output/"report.json").write_text(json.dumps(dict(status="PASS",runtime_qualified=False)))\n'
            f'assert selection.ACTIVE is {active!r}\n'
            'runtime.verify_runtime(a.runtime_report)\n'+finish+'\n')

    def execute(self,profile='normalized-open',extra=None):
        command=[str(self.consumer),'--runtime-report',str(self.inner),'--output',str(self.output)]
        return runner.execute(profile,self.outer if profile=='normalized-open' else self.inner,command+(extra or []))


    def abbreviated_report(self,argument,equals=False):
        self.script(extra='raise RuntimeError("ABBREVIATED_REPORT_REACHED_CONSUMER")')
        correct=self.root/'correct-component.json';correct.write_text('{}')
        foreign=self.root/'foreign-component.json';foreign.write_text('{"foreign":true}')
        self.built['native']['component_report']=runner.identity(correct)
        self.make.write_text(self.make.read_text().rstrip()+
            ' --native-report $(call disk_init_component_report,component_report)'+
            ' --providers-report $(call disk_init_component_report,component_report)\n')
        extra=[argument+'='+str(foreign)] if equals else [argument,str(foreign)]
        with self.assertRaisesRegex(AssertionError,'abbreviated report option'):
            self.execute(extra=extra)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.events,[('profile',False)])

    def test_native_report_abbreviation_is_rejected_before_original_main(self):
        self.abbreviated_report('--native-rep')

    def test_native_report_equals_abbreviation_is_rejected_before_original_main(self):
        self.abbreviated_report('--native-rep',True)

    def test_providers_report_abbreviation_is_rejected_before_original_main(self):
        self.abbreviated_report('--providers-rep')

    def test_providers_report_equals_abbreviation_is_rejected_before_original_main(self):
        self.abbreviated_report('--providers-rep',True)

    def test_short_native_prefix_is_rejected_before_original_main(self):
        self.abbreviated_report('--n')

    def test_original_main_preflight_and_final_readback_share_selection(self):
        self.script(finish='raise SystemExit(0)')
        result=self.execute()
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(self.events,[('profile',False),('runtime',True),('runtime',True),('profile',False)])
        self.assertFalse(result['runtime_qualified'])
        self.assertFalse(result['guest_credit_transferred'])
        self.assertTrue(result['selection_restored'])
        self.assertEqual(sorted(p.name for p in self.output.iterdir()),['report.json'])
        self.assertTrue(self.output.with_name('output-selection.json').is_file())

    def test_frozen_profile_remains_unselected_for_whole_execution(self):
        self.script(active=False)
        result=self.execute('frozen-open')
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(self.events,[('runtime',False)]*4)
        self.assertIsNone(result['selection'])

    def test_consumer_failure_restores_all_slots_and_argv(self):
        self.script(extra='raise RuntimeError("consumer failure")')
        with self.assertRaisesRegex(RuntimeError,'consumer failure'):self.execute()
        result=json.loads(self.output.with_name('output-selection.json').read_bytes())
        self.assertEqual(result['status'],'FAIL')
        self.assertTrue(result['selection_restored'])
        self.assertEqual(self.events,[('profile',False),('runtime',True)])

    def test_in_body_selection_tamper_is_rejected_and_restored(self):
        self.script(finish='selection.owned.open_owner=selection.frozen')
        with self.assertRaises(AssertionError):self.execute()
        self.assertIs(selection.owned.open_owner,selection.frozen)

    def test_validator_replacement_is_rejected(self):
        self.script(finish='runtime.verify_runtime=lambda path: None')
        with self.assertRaises(AssertionError):self.execute()

    def test_consumer_source_change_is_rejected_at_readback(self):
        self.script(finish='Path(__file__).write_text(Path(__file__).read_text()+"\\n# changed\\n")')
        with self.assertRaises(AssertionError):self.execute()

    def test_profile_receipt_change_is_rejected_at_readback(self):
        self.script(finish=f'Path({str(self.outer)!r}).write_text("changed")')
        with self.assertRaises(AssertionError):self.execute()

    def test_wrong_component_report_rejected_before_consumer(self):
        right=self.root/'right-report.json';right.write_text('{}')
        wrong=self.root/'wrong-report.json';wrong.write_text('{}')
        self.built['native']['usercopy_frame_report']=runner.identity(right)
        self.make.write_text('\t$(disk_init_runtime_consumer) '+str(self.consumer.relative_to(ROOT))+
            ' --native-report $(call disk_init_component_report,usercopy_frame_report)\n')
        self.script()
        with self.assertRaises(AssertionError):self.execute(extra=['--native-report',str(wrong)])
        self.assertEqual(self.events,[('profile',False)])
        self.assertFalse(self.output.exists())

    def test_duplicate_runtime_report_is_not_ambiguous(self):
        self.script()
        with self.assertRaises(AssertionError):self.execute(extra=['--runtime-report',str(self.inner)])
        self.assertEqual(self.events,[('profile',False)])

    def test_existing_selection_receipt_is_never_rewritten(self):
        self.script();path=self.output.with_name('output-selection.json');path.write_text('retained evidence')
        with self.assertRaises(AssertionError):self.execute()
        self.assertEqual(path.read_text(),'retained evidence')
        self.assertEqual(self.events,[])


class EntryContracts(unittest.TestCase):
    def test_optimized_entry_is_refused_before_work(self):
        for name in ('tools/run_disk_init_runtime_consumer.py','tools/ensure_disk_init_open_normalized_runtime.py',
                     'tests/disk_init_runtime_open_profile.py'):
            for flag in ('-O','-OO'):
                with self.subTest(name=name,flag=flag):
                    result=subprocess.run([sys.executable,'-I','-S','-B',flag,str(ROOT/name),'--help'],capture_output=True)
                    self.assertNotEqual(result.returncode,0)
                    self.assertIn(b'assertions',result.stderr)

    def test_make_routes_saved_normalized_and_frozen_profiles_explicitly(self):
        target='test-disk-init-owned-open-caller'
        for profile in ('frozen-open','normalized-open'):
            result=subprocess.run(['make','-s','-n',target,'DISK_INIT_RUNTIME_PROFILE='+profile,
                'DISK_INIT_RUNTIME_REPORT=/strict/inner/report.json',
                'DISK_INIT_RUNTIME_PROFILE_REPORT=/strict/profile/report.json'],cwd=ROOT,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            text=result.stdout.decode()
            if profile=='normalized-open':
                self.assertIn('tools/run_disk_init_runtime_consumer.py --profile normalized-open',text)
                self.assertIn('tools/ensure_disk_init_open_normalized_runtime.py',text)
                self.assertIn('--profile-report "/strict/profile/report.json"',text)
            else:
                self.assertIn('tools/ensure_disk_init_runtime.py',text)
                self.assertNotIn('run_disk_init_runtime_consumer.py',text)
            self.assertIn('tests/test_disk_init_owned_open_frame.py',text)
            self.assertIn('usercopy_frame_report',text)
            self.assertIn('usercopy_providers_report',text)


if __name__=='__main__':unittest.main()
