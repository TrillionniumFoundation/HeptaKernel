#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check exact source projection and real assembly boundaries, without a guest."""
from __future__ import annotations
import copy
from pathlib import Path
import sys
import tempfile
import unittest
if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer runtime source checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_timer_activate_runtime as runtime
import check_disk_init_timer_activate_runtime_source as guard
import test_disk_init_timer_activate_image_layout as layout_test


class RuntimeSource(unittest.TestCase):
    def test_complete_original_verifier_and_four_stack_call_ASTs(self):
        result = guard.check_image_builder()
        self.assertTrue(result['complete_original_verifier_recovered'])
        self.assertTrue(result['complete_original_verifier_AST_recovered'])
        self.assertEqual(result['removed_inherited_verifier_checks'], 0)
        self.assertEqual(result['original_stack_calls_per_build'], 4)
        self.assertEqual(result['original_stack_calls_per_reread'], 4)

    def test_original_four_modules_policies_and_exact_adapter_projection(self):
        result = guard.check_stack_adapters()
        self.assertEqual(len(result['projections']), 2)
        self.assertEqual(result['stack_limits'], dict(boot=65536, fault=16384, syscall=262144, irq=262144))
        self.assertIs(runtime.boot_stack, runtime.retained.boot_stack)
        self.assertIs(runtime.fault_stack, runtime.retained.fault_stack)
        self.assertIs(runtime.syscall_exit_stack.stack, runtime.boot_stack)
        self.assertIs(runtime.callback_finish_stack.prior, runtime.syscall_exit_stack)
        runtime.boot_stack.load_policy()
        runtime.fault_stack.load_policy()
        runtime.syscall_exit_stack.load_policy()
        runtime.callback_finish_stack.load_policy()
        self.assertFalse(result['inherited_numeric_stack_bounds_reused'])

    def test_removed_checks_wrong_boundary_and_margin_changes_rejected(self):
        files = set(guard.PINS) | set(guard.ADAPTERS.values()) | {'tools/build_disk_init_timer_activate_runtime.py'}
        mutations = (
            ('tools/check_disk_init_timer_activate_syscall_exit_stack.py',
             "'timer_activate_arguments_site'", "'timer_start_count_site'", 'stack'),
            ('tools/check_disk_init_timer_activate_syscall_exit_stack.py',
             "    timer=timer_transport.timer_binding(executable['linked']['path'],executable['image']['path'],s)\n", '', 'stack'),
            ('tools/check_disk_init_timer_activate_syscall_exit_stack.py',
             'configured_stack_bytes=262144,evaluated_stack_bytes=262144',
             'configured_stack_bytes=524288,evaluated_stack_bytes=524288', 'stack'),
            ('tools/check_disk_init_timer_activate_callback_finish_stack.py',
             'import check_disk_init_timer_activate_syscall_exit_stack as prior',
             'import check_disk_init_syscall_exit_stack as prior', 'stack'),
            ('tools/check_disk_init_timer_activate_callback_finish_stack.py',
             "required = maximum * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']",
             'required = maximum', 'stack'),
            ('tools/build_disk_init_timer_activate_runtime.py',
             '    verify_timer_activation(report)\n', '', 'image'),
            ('tools/build_disk_init_timer_activate_runtime.py',
             "    assert report['boot_stack_proof']['candidate_only'] is False\n", '', 'image'),
            ('tools/build_disk_init_timer_activate_runtime.py',
             "callback_finish_stack.prove(linked,physical)", "dict(status='PASS')", 'image'),
        )
        with tempfile.TemporaryDirectory(prefix='heptakernel-102-source-') as temporary:
            root = Path(temporary)
            for name in files:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / name).read_bytes())
            for name, old, new, kind in mutations:
                with self.subTest(file=name, change=old):
                    target = root / name
                    before = target.read_text()
                    self.assertIn(old, before)
                    target.write_text(before.replace(old, new, 1))
                    with self.assertRaises(AssertionError):
                        (guard.check_stack_adapters if kind == 'stack' else guard.check_image_builder)(root)
                    target.write_text(before)

    def test_real_elf_setup_boundary_and_current_physical_projection(self):
        with tempfile.TemporaryDirectory(prefix='heptakernel-102-stack-layout-') as temporary:
            output = Path(temporary)
            _, old, _ = layout_test.fixture(output, 'old101', runtime.retained.BOOT)
            _, images, physical = layout_test.fixture(output, 'new102', runtime.BOOT)
            comparison = dict(executable=dict(linked=dict(path=str(old[0])), image=dict(path=str(old[1]))))
            bound = runtime.physical_binding(*images, comparison)
            symbols = physical['symbols']
            self.assertEqual(bound['symbols'], symbols)
            parsed = [runtime.elf(path.read_bytes()) for path in images]
            setup = runtime.syscall_exit_stack.bind_setup(parsed, symbols)
            self.assertTrue(setup)
            runtime.syscall_exit_stack.bind_relevant_symbols(parsed, physical,
                runtime.syscall_exit_stack.KINDS[1], runtime.syscall_exit_stack.CALLBACK_KINDS[1])
            timer = runtime.timer_binding(*images, symbols)
            self.assertEqual(timer['argument_site'], symbols['setup_call_return'] + 9)
            self.assertEqual(timer['argument_site'], symbols['timer_activate_arguments_site'])
            with self.assertRaises(KeyError):
                runtime.retained.syscall_exit_stack.bind_setup(parsed, symbols)
            self.assertTrue(bound['native_timer_activate_containment']['all_writable_and_four_stack_addresses_unchanged'])

    def test_full_boot_caller_debt_cannot_be_replaced_by_component_bound(self):
        symbols = {runtime.native.EXPORT: 0x110000, 'timer_activate_call_site': 0x101000}
        child, debt = 5576, 32
        proof = dict(status='PASS', candidate_only=False, configured_stack_bytes=65536,
            evaluated_stack_bytes=65536, minimum_capacity_multiple=3, additional_reserve_bytes=4096,
            maximum_stack_bytes=6000, required_stack_bytes=22096,
            functions=[dict(start=0x100000, mode='boot', calls=[dict(address=0x101000,
                target=0x110000, caller_debt=debt, bound=debt + 8 + child)]),
                dict(start=0x110000, mode='native', bytes=child, calls=[])])
        component = dict(function_stack_bytes=child)
        result = runtime.timer_boot_call_stack(proof, symbols, component)
        self.assertEqual(result['caller_debt_bytes'], 32)
        self.assertEqual(result['required_for_this_call_bytes'], 3 * (32 + 8 + 5576) + 4096)
        self.assertFalse(result['standalone_numeric_bound_reused'])
        for key, value in (('candidate_only', True), ('configured_stack_bytes', 131072),
                           ('maximum_stack_bytes', child), ('required_stack_bytes', 20848)):
            with self.subTest(key=key):
                changed = copy.deepcopy(proof)
                changed[key] = value
                with self.assertRaises(AssertionError):
                    runtime.timer_boot_call_stack(changed, symbols, component)
        changed = copy.deepcopy(proof)
        changed['functions'][0]['calls'][0]['caller_debt'] = 0
        with self.assertRaises(AssertionError):
            runtime.timer_boot_call_stack(changed, symbols, component)


if __name__ == '__main__':
    unittest.main(verbosity=2)
