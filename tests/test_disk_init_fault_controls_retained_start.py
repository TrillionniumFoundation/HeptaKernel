#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject repeated original start cases that still satisfy legacy totals."""
import copy
import gzip
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_retained_start as start
import disk_init_fault_controls_retained_native_support as retained
import test_disk_init_anon_start as anonymous
import test_disk_init_paging_start as paging


def fixture(directory):
    seed = bytes(range(32)); (directory / 'seed.bin').write_bytes(seed)
    cases = start.plan(anonymous); rows, attempts = [], []
    addresses = [0x100020, 0x200020]
    for case in cases:
        before = start.initial(anonymous, seed, case)
        expected, after, observations = anonymous.prediction(before, case['lengths'], case['configuration'], addresses)
        actual = expected ^ int(case['compiled_control'])
        guarded = [anonymous.Root.guarded(raw) for raw in after]
        row = dict(name=case['name'], lengths=case['lengths'], configuration=case['configuration'],
            addresses=addresses, allocation_ranges=[[address - 32, address + size + 32]
                for address, size in zip(addresses, anonymous.SIZES, strict=True)],
            compiled_control=case['compiled_control'], actual=actual, observations=observations,
            provider_calls_expected=int(tuple(case['lengths']) == anonymous.SIZES),
            before_guarded_hex=[anonymous.Root.guarded(raw).hex() for raw in before],
            after_guarded_hex=[raw.hex() for raw in guarded])
        rows.append(row)
        attempt = dict(name=case['name'], lengths=case['lengths'], configuration=case['configuration'],
            expected_result=expected, compiled_control=case['compiled_control'])
        attempts.extend((dict(attempt, stage='before_call'), dict(attempt, stage='returned',
            actual=actual, output_sha256=[hashlib.sha256(raw).hexdigest() for raw in guarded])))
    (directory / 'attempts.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in attempts))
    path = directory / 'calls.jsonl.gz'
    def save(changed):
        path.write_bytes(gzip.compress(''.join(json.dumps(row) + '\n' for row in changed).encode(), compresslevel=1, mtime=0))
    save(rows)
    return rows, save, dict(seed=retained.identity(directory / 'seed.bin'),
        attempts=retained.identity(directory / 'attempts.jsonl'), trace=retained.identity(path),
        cases=[dict(name=row['name']) for row in cases if not row['compiled_control']],
        compiled_controls=[dict(name=row['name']) for row in cases if row['compiled_control']])


class StartCatalogControls(unittest.TestCase):
    def test_legacy_totals_cannot_accept_duplicate_case_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows, save, report = fixture(Path(tmp))
            before = anonymous.verify_saved(report['trace']['path'])
            retained.primary_scope(Path(anonymous.__file__).name, before)
            result = start.check(anonymous, report)
            self.assertEqual((result['ordered_calls_reread'], result['journal_rows_reread']), (123, 246))
            self.assertEqual(result['extra_native_executions'], 0)
            for row in rows:
                row['name'] = 'duplicated-case'
            save(rows)
            self.assertEqual(anonymous.verify_saved(report['trace']['path']), before)
            with self.assertRaisesRegex(ValueError, 'duplicated or reordered'):
                start.check(anonymous, report)

    def test_seeded_payload_guards_configuration_and_journal_are_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows, save, report = fixture(Path(tmp))
            for offset in (0, 32, 32 + anonymous.SIZES[0] - 1, anonymous.SIZES[0] + 63):
                changed = copy.deepcopy(rows)
                payload = bytearray.fromhex(changed[0]['before_guarded_hex'][0]); payload[offset] ^= 1
                changed[0]['before_guarded_hex'][0] = payload.hex(); save(changed)
                with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, 'seeded input or guard'):
                    start.check(anonymous, report)
            changed = copy.deepcopy(rows); changed[0]['configuration'][0] = 1; save(changed)
            with self.assertRaisesRegex(ValueError, 'duplicated or reordered'):
                start.check(anonymous, report)
            save(rows)
            path = Path(report['attempts']['path']); journal = path.read_text().splitlines()
            path.write_text('\n'.join(journal[:-1]) + '\n'); report['attempts'] = retained.identity(path)
            with self.assertRaisesRegex(ValueError, 'journal inventory'):
                start.check(anonymous, report)

    def test_paging_catalog_retains_all_original_provider_and_shape_domains(self):
        cases = start.plan(paging)
        self.assertEqual(len(cases), 218)
        self.assertEqual(sum(case['compiled_control'] for case in cases), 17)
        self.assertEqual(sum(case['configuration'] is None for case in cases), 94)
        originals = paging.original_cases()
        self.assertEqual([case['name'] for case in cases[:83]], ['original-' + row['name'] for row in originals])
        self.assertEqual([case['provider_status_expected'] for case in cases[:83]], [row['status'] for row in originals])
        for index in (0, 30, 82):
            first, receipt = start.initial(paging, bytes(range(32)), cases[index])
            self.assertEqual(first[paging.REQUEST:paging.REQUEST + 320], originals[index]['request'])
            self.assertEqual(first[paging.TABLES:paging.TABLES + 24576], originals[index]['tables'])
            self.assertEqual(receipt, originals[index]['receipt'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
