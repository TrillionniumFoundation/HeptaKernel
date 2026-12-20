#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source custody controls for the separately versioned retirement start owner."""
from __future__ import annotations

import copy
import json
import unittest

import disk_init_loader_retire_start_build_support as support


class SourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = support.SOURCE.read_bytes()
        cls.original = support.ORIGINAL.read_bytes()
        cls.abi = json.loads(support.ABI.read_bytes())

    def bind(self, source=None, abi=None):
        return support.bind_bytes(self.source if source is None else source,
                                  self.original, self.abi if abi is None else abi)

    def mutated(self, before, after):
        assert self.source.count(before) == 1, before
        raw = self.source.replace(before, after)
        abi = copy.deepcopy(self.abi)
        # Updating declared hashes must not silently authorize a new v1 body.
        abi['source_identity'] = support.blob_identity(raw)
        for name in abi['added_function_identities']:
            abi['added_function_identities'][name] = support.blob_identity(support.functions(raw)[name])
        return raw, abi

    def test_complete_original_is_recovered(self):
        bound = self.bind()
        self.assertEqual(bound['recovered_original_source'], support.blob_identity(self.original))
        self.assertEqual((bound['original_function_count'], bound['new_function_count']), (17, 20))
        self.assertTrue(support.source_binding()['derived']['original_definition_rename_only'])

    def test_retained_original_entry_cannot_change(self):
        raw, abi = self.mutated(b'  f0__v33:u64 = const() {"value":16}',
                                b'  f0__v33:u64 = const() {"value":15}')
        with self.assertRaises(AssertionError):
            self.bind(raw, abi)

    def test_retained_read_helper_cannot_change(self):
        before = support.functions(self.source)['retire_load64']
        after = before.replace(b'{"value":32}', b'{"value":31}')
        self.assertNotEqual(before, after)
        raw, abi = self.mutated(before, after)
        with self.assertRaises(AssertionError):
            self.bind(raw, abi)

    def test_count_cannot_increment_twice(self):
        raw, abi = self.mutated(b'  one:u64 = const() {"value":1}',
                                b'  one:u64 = const() {"value":2}')
        with self.assertRaises(AssertionError):
            self.bind(raw, abi)

    def test_count_cannot_move_after_retirement(self):
        count = b'  _ = call(retire_observation,count_at,next) {"function":"retire_store64"}\n'
        retire = b'  status:u64 = call(retire_request,retire_tables,retire_receipt) {"function":"retire_original"}\n'
        raw, abi = self.mutated(count + retire, retire + count)
        with self.assertRaises(AssertionError):
            self.bind(raw, abi)

    def test_status_cannot_overwrite_count(self):
        raw, abi = self.mutated(b'  status_at:u64 = const() {"value":8}',
                                b'  status_at:u64 = const() {"value":0}')
        with self.assertRaises(AssertionError):
            self.bind(raw, abi)

    def test_outer_refusal_cannot_be_success(self):
        raw, abi = self.mutated(b'  shape_error:u64 = const() {"value":18446744073709551594}',
                                b'  shape_error:u64 = const() {"value":0}')
        with self.assertRaises(AssertionError):
            self.bind(raw, abi)

    def test_observation_extent_cannot_shrink(self):
        raw, abi = self.mutated(b'  bytes:u64 = const() {"value":16}',
                                b'  bytes:u64 = const() {"value":8}')
        with self.assertRaises(AssertionError):
            self.bind(raw, abi)

    def test_table_separation_cannot_shrink(self):
        raw, abi = self.mutated(b'  table_bytes:u64 = const() {"value":24576}',
                                b'  table_bytes:u64 = const() {"value":4096}')
        with self.assertRaises(AssertionError):
            self.bind(raw, abi)

    def test_ordered_subtraction_cannot_reverse(self):
        raw, abi = self.mutated(b'int.sub.wrap(left_other,left_observation)',
                                b'int.sub.wrap(left_observation,left_other)')
        with self.assertRaises(AssertionError):
            self.bind(raw, abi)

    def test_stack_capacity_cannot_increase(self):
        abi = copy.deepcopy(self.abi)
        abi['stack_policy']['fixed_stack_bytes'] = 262144
        with self.assertRaises(AssertionError):
            self.bind(abi=abi)

    def test_caller_ownership_cannot_disappear(self):
        abi = copy.deepcopy(self.abi)
        abi['caller_preconditions'] = []
        with self.assertRaises(AssertionError):
            self.bind(abi=abi)

    def test_runtime_qualification_cannot_be_inferred(self):
        abi = copy.deepcopy(self.abi)
        abi['scope']['runtime_qualified'] = True
        with self.assertRaises(AssertionError):
            self.bind(abi=abi)

    def test_geometry_fixture_is_only_exact_pure_functions(self):
        raw = support.geometry_source()
        names = list(support.functions(raw))
        self.assertEqual(names, ['f0', 'retire_numeric_extent', 'retire_start_separate'])
        self.assertNotIn(b'privilege', raw)
        self.assertNotIn(b'retire_original', raw)
        self.assertNotIn(b'retire_load64', raw)
        self.assertNotIn(b'retire_store64', raw)
        self.assertGreater(len(support.geometry_cases()), 700)


if __name__ == '__main__':
    unittest.main(verbosity=2)
