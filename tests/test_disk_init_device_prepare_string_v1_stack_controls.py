#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check exact independent runtime103 wrapper derivations without execution."""
import argparse
import ast
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_device_prepare_string_v1_stack_controls as controls
ORIGINAL_ROOT = controls.ROOT


class DerivationControls(unittest.TestCase):
    def original(self, name):
        return (ORIGINAL_ROOT / 'tests' / (controls.COHORTS[name]['module'] + '.py')).read_bytes()

    def test_complete_inverse_for_every_wrapper(self):
        for name in controls.COHORTS:
            with self.subTest(cohort=name):
                raw = self.original(name)
                source, receipt = controls.derive(name, raw)
                restored = source
                for edit in reversed(receipt['edits']):
                    at = edit['offset']
                    self.assertEqual(restored[at:at + len(edit['after'])], edit['after'])
                    restored = restored[:at] + edit['before'] + restored[at + len(edit['after']):]
                original = next(ast.get_source_segment(raw.decode(), n) for n in ast.parse(raw).body
                    if isinstance(n, ast.FunctionDef) and n.name == 'run_controls')
                self.assertEqual(restored, original)
                self.assertFalse(receipt['original_oracle_functions_changed'])
                self.assertFalse(receipt['original101_entrypoint_pass_claimed'])

    def test_changed_original_is_rejected(self):
        for name in controls.COHORTS:
            with self.subTest(cohort=name), self.assertRaisesRegex(ValueError, 'Original control source identity'):
                controls.derive(name, self.original(name) + b'\n')

    def test_boot_entrypoint_is_byte_identical(self):
        source, receipt = controls.derive('boot', self.original('boot'))
        self.assertEqual(receipt['edits'], [])
        self.assertEqual(receipt['original_function_sha256'], receipt['derived_function_sha256'])
        self.assertTrue(receipt['original_entrypoint_reused_unchanged'])
        self.assertNotIn('verified_runtime103', source)

    def test_new_wrappers_do_not_rebind_original_verifier(self):
        for name in ('fault', 'syscall', 'callback'):
            with self.subTest(cohort=name):
                source, receipt = controls.derive(name, self.original(name))
                self.assertIn('verified_runtime103(runtime_report)', source)
                self.assertNotIn('runtime.verify_runtime(', source)
                self.assertNotIn('runtime.verify_runtime =', source)
                self.assertFalse(receipt['original_entrypoint_reused_unchanged'])
        source, _ = controls.derive('syscall', self.original('syscall'))
        self.assertIn("assert built['native_linked_object_count']==103", source)
        self.assertIn("assert callback_kind=='native-dispatch'", source)

    def test_complete_census(self):
        self.assertEqual({n: r['expected'] for n, r in controls.COHORTS.items()},
                         dict(boot=48, fault=40, syscall=57, callback=19))
        self.assertEqual(sum(r['expected'] for r in controls.COHORTS.values()), 164)


def main():
    global ORIGINAL_ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original-root', type=Path, default=ORIGINAL_ROOT)
    ORIGINAL_ROOT = parser.parse_args().original_root.resolve()
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(DerivationControls))
    if not result.wasSuccessful():
        raise SystemExit(1)


if __name__ == '__main__':
    main()
