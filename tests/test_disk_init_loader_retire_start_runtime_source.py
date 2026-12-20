#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check complete runtime103 source preservation and actual unexecuted ELF views."""
from __future__ import annotations
import copy
from pathlib import Path
import sys
import tempfile
import unittest
if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retirement image checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_loader_retire_start_runtime as runtime
import check_disk_init_loader_retire_start_runtime_source as guard
import test_disk_init_loader_retire_start_image_layout as layout_test


class RuntimeSource(unittest.TestCase):
    def test_complete_inherited_verifier_and_original_prover_identity(self):
        result = guard.check_image_builder()
        self.assertTrue(result['complete_original_verifier_recovered'])
        self.assertTrue(result['complete_original_verifier_AST_recovered'])
        self.assertEqual(result['removed_inherited_verifier_checks'], 0)
        self.assertEqual(result['original_stack_calls_per_build'], 4)
        self.assertEqual(result['original_stack_calls_per_reread'], 4)
        for name in ('boot_stack', 'fault_stack', 'syscall_exit_stack', 'callback_finish_stack'):
            self.assertIs(getattr(runtime, name), getattr(runtime.retained, name))
        self.assertEqual(guard.check_stack_adapters(), guard.prior.check_stack_adapters())
        self.assertEqual(runtime.source_contract()['current_native_objects'], 103)
        self.assertEqual(len(runtime.COMPILERS), 14)

    def test_dropped_inherited_assertion_and_fabricated_stack_proof_rejected(self):
        files = {guard.RETAINED, guard.CANDIDATE}
        mutations = (
            ("    verify_loader_retirement(report)\n", ''),
            ("    assert report['boot_stack_proof']['candidate_only'] is False\n", ''),
            ("callback_finish_stack.prove(linked,physical)", "dict(status='PASS')"),
            ("report['native_linked_object_count']==report['native']['linked_object_count']==103",
             "report['native_linked_object_count']==report['native']['linked_object_count']==102"),
        )
        with tempfile.TemporaryDirectory(prefix='heptakernel-103-source-') as temporary:
            root = Path(temporary)
            for name in files:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / name).read_bytes())
            target = root / guard.CANDIDATE
            original = target.read_text()
            for old, new in mutations:
                with self.subTest(mutation=old):
                    self.assertIn(old, original)
                    target.write_text(original.replace(old, new, 1))
                    with self.assertRaises(AssertionError):
                        guard.check_image_builder(root)
            target.write_text(original)
            guard.check_image_builder(root)

    def test_real_three_generation_images_and_retirement_order(self):
        # The fixtures deliberately contain one-byte unexecuted native stubs.
        # This checks linked instruction/storage contracts only; no native or
        # guest execution credit is taken from this test.
        with tempfile.TemporaryDirectory(prefix='heptakernel-103-image-') as temporary:
            output = Path(temporary)
            _, old101, _ = layout_test.fixture(output, 'old101', runtime.retained.retained.BOOT)
            _, old102, _ = layout_test.fixture(output, 'old102', runtime.retained.BOOT)
            _, current, physical = layout_test.fixture(output, 'new103', runtime.BOOT)
            def executable(images):
                return dict(linked=dict(path=str(images[0])), image=dict(path=str(images[1])))
            comparison = dict(executable=executable(old102),
                comparison_predecessor=dict(executable=executable(old101)))
            bound = runtime.physical_binding(*current, comparison)
            symbols = physical['symbols']
            self.assertEqual(bound['symbols'], symbols)
            retirement = runtime.loader_alias_retire_binding(*current, symbols)
            self.assertEqual(retirement['root_bytes'], [320, 24576, 64, 16])
            self.assertEqual(retirement['argument_site'], symbols['elf_pages_guard_return'])
            self.assertEqual(retirement['guard_return'], symbols['anon_init_arguments_site'])
            self.assertEqual(len(runtime.call_binding(*current, symbols)), 29)
            observation = runtime.boot_observe_binding(*current, symbols)
            self.assertEqual(observation['call_sites'], 1)
            self.assertEqual(observation['retirement_hia_publication_boundaries'], 2)
            self.assertTrue(runtime.pages_start_alias_binding(*current, symbols)['strict_publication_reload_and_retirement_bytes_bound'])
            parsed = [runtime.elf(path.read_bytes()) for path in current]
            self.assertTrue(runtime.syscall_exit_stack.bind_setup(parsed, symbols))
            views = bound['native_loader_retire_start_containment']
            self.assertTrue(views['all_writable_and_four_stack_addresses_unchanged'])
            self.assertTrue(views['original_8192_byte_copy_window_excluded'])

    def test_actual_call_debt_and_stack_reserve_are_required(self):
        symbols = {runtime.native.EXPORT: 0x110000, 'loader_retire_start_call_site': 0x101000}
        child, debt = 9032, 32
        proof = dict(status='PASS', candidate_only=False, configured_stack_bytes=65536,
            evaluated_stack_bytes=65536, minimum_capacity_multiple=3, additional_reserve_bytes=4096,
            maximum_stack_bytes=9200, required_stack_bytes=31696,
            functions=[dict(start=0x100000, mode='boot', calls=[dict(address=0x101000,
                target=0x110000, caller_debt=debt, bound=debt + 8 + child)]),
                dict(start=0x110000, mode='native', bytes=child, calls=[])])
        standalone = dict(export_stack_bytes=child)
        result = runtime.loader_boot_call_stack(proof, symbols, standalone)
        self.assertEqual(result['required_for_this_call_bytes'], 3 * (debt + 8 + child) + 4096)
        self.assertEqual(result['caller_debt_bytes'], debt)
        self.assertFalse(result['standalone_numeric_bound_reused'])
        for key, value in (('candidate_only', True), ('configured_stack_bytes', 131072),
                ('maximum_stack_bytes', child), ('required_stack_bytes', 31000),
                ('minimum_capacity_multiple', 1), ('additional_reserve_bytes', 0)):
            changed = copy.deepcopy(proof)
            changed[key] = value
            with self.subTest(field=key), self.assertRaises(AssertionError):
                runtime.loader_boot_call_stack(changed, symbols, standalone)
        changed = copy.deepcopy(proof)
        changed['functions'][0]['calls'][0]['caller_debt'] = 0
        with self.assertRaises(AssertionError):
            runtime.loader_boot_call_stack(changed, symbols, standalone)


if __name__ == '__main__':
    unittest.main(verbosity=2)
