#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-buffer controls for the new prepared default observers."""
from __future__ import annotations
from pathlib import Path
import ast
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_disk_init_prepared_runtime120_default_observer_v1 as author
import disk_init_prepared_runtime120_default_observer_helpers_v1 as helpers
import disk_init_prepared_runtime120_default_observer_v1 as observed
import disk_init_prepared_runtime120_default_vm_reference_v1 as vm
import test_disk_init_prepared_runtime120_default_vm_reference_v1 as fixtures

class CompleteOwnerObserverTests(unittest.TestCase):
    def setUp(self):
        self.fixture=vm.shared.coordinator.fixture([(vm.shared.coordinator.LOW,128*4096,1,1)])
        self.symbols=dict(fixtures.SYMBOLS,anon_pt_a=fixtures.SYMBOLS["anon_context"]+32768,
            anon_pt_b=fixtures.SYMBOLS["anon_context"]+36864)
        initial=vm.prepared.cold(self.symbols,vm.prepared.policy.accepted_image(filesz=256),
            self.fixture["pool"],self.fixture["claim"])
        self.model=vm.Model(initial)
        self.model.anonymous(9,(0,4096,3,0x22,vm.MASK,0))
        self.model.inspect(1|(1<<16)|(7<<24))
        self.packed=dict(owners=self.model.owners,owner_state=vm.shared.owner_model(self.model.owners))

    def read(self,actual,init=None):
        init=vm.words(1,0) if init is None else init
        def get(name,size):
            data=actual if name=="anon_context" else init if name=="anon_init_state" else None
            assert data is not None and len(data)==size
            return data
        return helpers.owner_observation(get,self.symbols,self.packed)

    def test_complete_owner_accepts_exact_independently_predicted_bytes(self):
        value=self.read(self.model.owners)
        self.assertEqual(value["complete_owner_and_private_bytes_compared"],65600)
        self.assertTrue(value["required_authored_hardware_ad_bits_compared"])

    def test_every_official_private_and_immutable_region_rejects_byte_changes(self):
        for offset in (0,255,256,383,384,448,544,752,976,1168,1408,1584,2048,
                       4096,8192,8736,9280,12288,16384,16928,20480,24576,
                       40960,53248,53312,65599):
            with self.subTest(offset=offset):
                changed=bytearray(self.model.owners);changed[offset]^=1
                with self.assertRaises(AssertionError):self.read(bytes(changed))

    def test_real_mapping_and_nonpresent_ad_history_are_bound(self):
        active=32768+vm.word(self.model.owners,280)*4096
        for offset,mask in ((active+1,16),(active+8,32)):
            with self.subTest(offset=offset):
                changed=bytearray(self.model.owners);changed[offset]^=mask
                with self.assertRaises(AssertionError):self.read(bytes(changed))

    def test_required_authored_access_bits_cannot_be_removed(self):
        active=32768+vm.word(self.model.owners,280)*4096
        changed=bytearray(self.model.owners);changed[active]&=~0x60
        with self.assertRaises(AssertionError):self.read(bytes(changed))

    def test_complete_cold_call_count_and_status_are_bound(self):
        for changed in (vm.words(0,0),vm.words(1,1<<32),vm.words(2,0)):
            with self.subTest(initialized=changed.hex()):
                with self.assertRaises(AssertionError):self.read(self.model.owners,changed)


class ContextAndDerivationTests(unittest.TestCase):
    def test_every_original_function_is_retained_by_explicit_inverse(self):
        result=author.check()
        self.assertTrue(result["complete_original_function_inverses"])
        self.assertEqual(len(result["functions"]),8)
        self.assertFalse(result["original_modules_or_globals_modified"])
        self.assertEqual(result["original_case_count"],24)

    def test_usercopy_generated_plan_comparison_requires_new_full_v2_plan(self):
        allocation=vm.shared.coordinator.fixture([(vm.shared.coordinator.LOW,128*4096,1,1)])
        with tempfile.TemporaryDirectory() as folder:
            fixture=fixtures.fixture(Path(folder),"runtime","a")
            fixture["program"]["plan"]=observed.usercopy_original.plan("a")
            fixture["program"]["actual_syscall_goal"]=29
            expected=helpers.oracle.expected(fixture,fixtures.SYMBOLS,
                allocation["pool"],allocation["claim"],"usercopy")
        old,new=expected["plan"],expected["prepared"]["copy_plan"]
        self.assertEqual(len(old),192);self.assertEqual(len(new),192)
        self.assertNotEqual(old[:16],new[:16])
        self.assertEqual(old[16:],new[16:])
        # Exercise the exact comparison expression derived into observe_usercopy.
        # This is a focused byte contract check, not a synthetic whole guest.
        tree=ast.parse((ROOT/author.OUTPUT).read_text())
        function=next(n for n in tree.body
            if isinstance(n,ast.FunctionDef) and n.name=="observe_usercopy")
        matches=[n for n in function.body if isinstance(n,ast.Expr)
            and isinstance(n.value,ast.Call)
            and isinstance(n.value.func,ast.Name) and n.value.func.id=="compare"
            and len(n.value.args)==3 and isinstance(n.value.args[2],ast.Constant)
            and n.value.args[2].value=="last complete owner-derived copy plan"]
        self.assertEqual(len(matches),1)
        code=compile(ast.Module(body=matches,type_ignores=[]),
                     str(ROOT/author.OUTPUT),"exec",dont_inherit=True,optimize=0)
        def check(plan):
            context=bytearray(122880)
            at=observed.usercopy_original.PLAN;context[at:at+192]=plan
            exec(code,{"compare":helpers.compare,"context":bytes(context),
                "expected":expected,"usercopy_original":observed.usercopy_original})
        check(new)
        with self.assertRaises(AssertionError):check(old)
        for offset in (0,8,63,64,127,128,191):
            with self.subTest(offset=offset):
                changed=bytearray(new);changed[offset]^=1
                with self.assertRaises(AssertionError):check(bytes(changed))

    def test_full_122880_context_has_no_unchecked_tail(self):
        allocation=vm.shared.coordinator.fixture([(vm.shared.coordinator.LOW,128*4096,1,1)])
        with tempfile.TemporaryDirectory() as folder:
            fixture=fixtures.fixture(Path(folder),"runtime","a")
            symbols=dict(fixtures.SYMBOLS,system_context=fixtures.SYMBOLS["anon_context"],
                system_context_end=fixtures.SYMBOLS["anon_context"]+122880,
                frame_bridge_context=fixtures.SYMBOLS["anon_context"]+65600)
            packed=helpers.oracle.expected(fixture,symbols,allocation["pool"],allocation["claim"],"runtime")
        full=bytearray(122880);full[:65600]=packed["owners"]
        full[65600:79312]=packed["context"]
        full[79312:79448]=packed["private_request"]
        full[79448:79512]=packed["copy_plan_request"]
        full[79512:79704]=packed["copy_plan"]
        fs=helpers.scalar.fs
        full[fs.OWNER_OFFSET:fs.END_OFFSET]=packed["fs"]
        def check(raw):
            def at(address,size):
                offset=address-symbols["system_context"]
                assert 0<=offset and offset+size<=len(raw)
                return raw[offset:offset+size]
            def get(name,size):return at(symbols[name],size)
            return helpers.extended_observation(at,get,symbols,packed,True,True,{})
        self.assertEqual(check(bytes(full))["complete_system_context_extent"],122880)
        for offset in (65600,79311,79312,79447,79448,79511,79512,79703,79704,
                       fs.OWNER_OFFSET-1,fs.OWNER_OFFSET,fs.END_OFFSET-1,fs.END_OFFSET,122879):
            with self.subTest(offset=offset):
                changed=bytearray(full);changed[offset]^=1
                with self.assertRaises(AssertionError):check(bytes(changed))

if __name__=="__main__":
    def no_execution(event,args):
        if event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym","os.system",
                     "os.exec","os.posix_spawn","os.spawn","os.fork","os.forkpty"):
            raise AssertionError("Pure observer test attempted execution: "+event)
    sys.addaudithook(no_execution)
    unittest.main()
