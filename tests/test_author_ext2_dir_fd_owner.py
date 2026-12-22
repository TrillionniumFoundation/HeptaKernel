#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete-source and inverse controls for the additive directory FD owner."""
from __future__ import annotations
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = ROOT / 'tools/author_ext2_dir_fd_owner.py'
spec = importlib.util.spec_from_file_location('directory_fd_owner_author_under_test', AUTHOR)
author = importlib.util.module_from_spec(spec)
spec.loader.exec_module(author)


def functions(raw):
    matches = list(re.finditer(r'^fn ([A-Za-z0-9_]+)\(.*?^end\n', raw.decode(), re.M | re.S))
    result = {m.group(1): m.group(0) for m in matches}
    assert len(result) == len(matches)
    return result


class AuthoredDirectoryOwner(unittest.TestCase):
    def test_complete_authored_source(self):
        raw, report = author.author(ROOT)
        self.assertEqual(raw, (ROOT / 'src/ext2_dir_fd_owner.hepta').read_bytes())
        self.assertEqual(report['unchanged_complete_inverse_helpers'], 92)
        self.assertEqual(report['functions'], 112)
        self.assertEqual((report['native_compilations'], report['native_calls'], report['guest_executions']), (0, 0, 0))
        self.assertFalse(report['canonical_abi_changed'])
        self.assertFalse(report['default_runtime_integrated'])

    def test_independent_complete_inverse_of_every_retained_function(self):
        raw, report = author.author(ROOT)
        generated = functions(raw)
        originals = {path: functions((ROOT / path).read_bytes()) for path in author.PINS}
        retained_names = {row['name'] for row in report['original_helpers']}
        self.assertEqual(len(retained_names), 92)
        for row in report['original_helpers']:
            with self.subTest(function=row['name']):
                actual = generated['dfo_' + row['name']]
                actual = actual.replace('fn dfo_' + row['name'] + '(', 'fn ' + row['name'] + '(', 1)
                actual = re.sub(r'"function":"dfo_([A-Za-z0-9_]+)"',
                    lambda m: '"function":"' + m.group(1) + '"' if m.group(1) in retained_names else m.group(0), actual)
                original = originals[row['source']][row['name']]
                self.assertEqual(actual, original)
                self.assertEqual(len(original.encode()), row['bytes'])
                self.assertEqual(author.sha(original.encode()), row['sha256'])

    def test_complete_original_pin_refuses_even_unselected_trailing_change(self):
        with tempfile.TemporaryDirectory(prefix='dir-fd-source-control-') as name:
            root = Path(name)
            for path in author.PINS:
                p = root / path
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes((ROOT / path).read_bytes())
            for path in author.PINS:
                with self.subTest(source=path):
                    p = root / path
                    original = p.read_bytes()
                    p.write_bytes(original + b'\n')
                    with self.assertRaisesRegex(ValueError, 'Pinned original source changed'):
                        author.author(root)
                    p.write_bytes(original)
            self.assertEqual(author.author(root)[0], author.author(ROOT)[0])

    def test_abi_regions_cover_context_without_aliases(self):
        abi = json.loads((ROOT / 'compatibility/native-ext2-dir-fd-owner-abi.json').read_bytes())
        self.assertEqual(abi['canonical']['bytes'], 8992)
        self.assertTrue(abi['canonical']['abi_unchanged'])
        self.assertFalse(abi['canonical']['ext2_inode_stored_here'])
        self.assertEqual(abi['exports'], author.EXPORTS)
        self.assertEqual(abi['parameter_codes'], [6, 7, 7])
        self.assertEqual(abi['output']['exact_bytes'], 4096)
        fields = ('request', 'owner_header', 'typed_rows', 'canonical', 'canonical_mirror',
                  'original_reply', 'unused_scratch', 'staged_output', 'coordinator')
        position = 0
        for field in fields:
            first, length = abi['context'][field]
            self.assertEqual(first, position, field)
            position += length
        self.assertEqual(position, author.CONTEXT_BYTES)
        self.assertEqual(abi['context']['canonical'], [author.STATE, author.STATE_BYTES])
        self.assertEqual(abi['context']['canonical_mirror'], [author.MIRROR, author.STATE_BYTES])
        self.assertEqual(abi['context']['staged_output'], [author.STAGE, author.OUTPUT_BYTES])
        self.assertEqual(abi['context']['coordinator'], [author.COORD, author.COORD_BYTES])
        self.assertFalse(abi['mirror']['proves_no_bypass'])
        self.assertFalse(abi['mirror']['detects_all_aba'])
        self.assertTrue(abi['mirror']['exclusive_ownership_is_precondition'])

    def test_all_calls_resolve_and_only_two_provider_sites_exist(self):
        raw, report = author.author(ROOT)
        defs = functions(raw)
        imports = set(report['imports'])
        calls = re.findall(r'"function":"([A-Za-z0-9_]+)"', raw.decode())
        self.assertTrue(set(calls) <= set(defs) | imports)
        self.assertEqual({name: calls.count(name) for name in imports},
                         {'native_ext2_dir_linear': 1, 'native_ext2_dir_emit_batch': 1})
        self.assertEqual(len(defs), 112)
        self.assertLessEqual(len(defs), 128)
        self.assertLessEqual(len(raw), 1048576)

    def test_actual_author_cli_refuses_changed_complete_generated_source(self):
        with tempfile.TemporaryDirectory(prefix='dir-fd-cli-control-') as name:
            root = Path(name)
            for path in [*author.PINS, 'tools/author_ext2_dir_fd_owner.py', 'src/ext2_dir_fd_owner.hepta']:
                p = root / path
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes((ROOT / path).read_bytes())
            command = [sys.executable, '-I', '-S', '-B', str(root / 'tools/author_ext2_dir_fd_owner.py')]
            before = subprocess.run(command, capture_output=True, check=False)
            self.assertEqual(before.returncode, 0, before.stderr.decode())
            self.assertTrue(json.loads(before.stdout)['source_exact'])
            target = root / 'src/ext2_dir_fd_owner.hepta'
            target.write_bytes(target.read_bytes() + b'\n')
            after = subprocess.run(command, capture_output=True, check=False)
            self.assertNotEqual(after.returncode, 0)
            self.assertIn(b'Directory FD owner source differs', after.stderr)
            self.assertEqual(after.stdout, b'')


if __name__ == '__main__':
    unittest.main()
