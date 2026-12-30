#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bcmp source/dependency provenance controls, with no compiler or target calls."""
from pathlib import Path
import os
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / 'tools')]
import linux_bcmp_v1_reference as reference


class BcmpReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='bcmp-reference-provenance-')
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def original_copy(self):
        root = self.root / 'source-copy'
        names = [reference.LOCK, *reference.original_sources()['files']]
        for name in names:
            destination = root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(reference.ROOT / name, destination)
        return root

    def dependency(self, text):
        path = self.root / 'reference.d'
        path.write_text('reference.so: ' + text + '\n')
        return path

    def test_original_function_bytes_are_exact_and_full(self):
        unit, rows = reference.original_definitions()
        original = (reference.ROOT / reference.SOURCE).read_bytes()
        self.assertEqual(len(original), 18566)
        self.assertEqual([(row['name'], row['first_line'], row['bytes']) for row in rows],
                         [('memcmp', 655, 577), ('bcmp', 695, 82)])
        self.assertEqual(sum(row['bytes'] for row in rows), 659)
        for row in rows:
            at, size, source_at = row['translation_unit_offset'], row['bytes'], row['original_offset']
            self.assertEqual(unit[at:at + size], original[source_at:source_at + size])
            self.assertEqual(reference.sha(unit[at:at + size]), row['sha256'])
        self.assertIn(b'#ifdef CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS\n', unit)
        self.assertIn(b'\t\tif ((res = *su1 - *su2) != 0)\n', unit)
        self.assertIn(b'int bcmp(const void *a, const void *b, size_t len)\n{\n\treturn memcmp(a, b, len);\n}', unit)
        self.assertNotIn(b'#undef memcmp', unit)
        self.assertEqual(unit.count(b'#define memcmp oracle_memcmp\n'), 1)
        self.assertEqual(unit.count(b'#define bcmp oracle_bcmp\n'), 1)
        self.assertEqual(reference.exports, ('oracle_bcmp', 'oracle_memcmp'))
        self.assertEqual(reference.c_signatures()['oracle_bcmp'],
                         dict(result='signed-int32', parameters=['const-void-pointer', 'const-void-pointer', 'unsigned-size_t64']))

    def test_complete_source_changes_are_rejected_before_extraction(self):
        root = self.original_copy()
        source = root / reference.SOURCE
        raw = source.read_bytes()
        source.write_bytes(raw.replace(b'linux/lib/string.c', b'Linux/lib/string.c', 1))
        with self.assertRaisesRegex(ValueError, 'Complete pinned source differs'):
            reference.original_definitions(root)

    def test_lock_content_and_source_modes_are_binding(self):
        root = self.original_copy()
        source = root / reference.SOURCE
        original_mode = reference.mode(source)
        source.chmod(original_mode ^ 0o100)
        with self.assertRaisesRegex(ValueError, 'Complete pinned source differs'):
            reference.original_sources(root)
        source.chmod(original_mode)
        lock = root / reference.LOCK
        lock.write_bytes(lock.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'Pinned source lock changed'):
            reference.original_sources(root)

    def test_only_the_generated_translation_unit_is_a_compiler_dependency(self):
        source = self.root / 'bcmp-reference.c'
        source.write_bytes(reference.original_definitions()[0])
        result = reference.dependency_binding(self.dependency(str(source)), source, self.root)
        self.assertEqual(result['count'], 1)
        self.assertTrue(result['exact_set'])
        self.assertEqual(result['inputs'], {source.name: reference.identity(source)})
        other = self.root / 'injected.h'
        other.write_bytes(b'#define count 0\n')
        for tokens in (str(source) + ' ' + str(other), str(source) + ' ' + str(source), str(other)):
            with self.subTest(tokens=tokens), self.assertRaises(ValueError):
                reference.dependency_binding(self.dependency(tokens), source, self.root)

    def test_escaped_dependency_and_strict_json_boundaries(self):
        self.assertEqual(reference.dependency_tokens(b'reference.so: /tmp/a\\ b/$$x\\#y.c\\\n\n'),
                         ['/tmp/a b/$x#y.c'])
        for raw in (b'wrong.so: x\n', b'reference.so: x\\', b'reference.so: $HOME/x\n',
                    b'reference.so: x # hidden\n', b'reference.so: x\0\n'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reference.dependency_tokens(raw)
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reference.strict(raw)

    def test_controlled_scalar_configuration_and_compiler_environment(self):
        with patch.dict(os.environ, {'CPATH': '/unexpected', 'GCC_EXEC_PREFIX': '/unexpected',
                                    'LD_PRELOAD': '/unexpected.so', 'COMPILER_PATH': '/unexpected'}):
            env = reference.environment(self.root)
        self.assertEqual(env, dict(PATH='/usr/bin:/bin', LC_ALL='C', LANG='C', TMPDIR=str(self.root / 'temporary')))
        argv = reference.compile_argv('/usr/bin/gcc', self.root, 1)
        for flag in ('-UCONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS', '-fno-builtin', '-ffreestanding',
                     '-nostdinc', '-nostdlib', '-Wl,--no-undefined', '-MD'):
            self.assertIn(flag, argv)
        self.assertFalse(any(flag.startswith('-D') for flag in argv))
        self.assertIn(b'#if defined(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS)\n#error', reference.PREAMBLE)


if __name__ == '__main__':
    unittest.main()
